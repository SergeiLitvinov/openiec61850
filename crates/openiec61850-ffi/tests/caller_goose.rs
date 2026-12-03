//! Caller memory, retry/clock boundaries and parity with the original Rust scheduler.
use core::{ffi::c_void, mem};
use openiec61850_ffi::*;

#[repr(align(64))]
struct Storage([u8; 4096]);
fn config(mode: u32) -> OpenIec61850GooseArenaConfig {
    OpenIec61850GooseArenaConfig {
        abi_version: OPENIEC61850_ABI_VERSION_1,
        mode,
        configuration_revision: 17,
        minimum_interval_ms: 1,
        maximum_interval_ms: 50,
        time_allowed_to_live_multiplier: 3,
        simulation: 1,
        needs_commissioning: 1,
        interval_count: 0,
        intervals_ms: [0; 32],
    }
}
fn layout() -> OpenIec61850GooseArenaLayout {
    let mut layout = OpenIec61850GooseArenaLayout::default();
    assert_eq!(
        unsafe { openiec61850_goose_arena_layout(&raw mut layout) },
        0
    );
    assert!(layout.bytes <= 4096 && layout.alignment <= 64);
    layout
}

#[test]
fn retained_payload_and_utc_follow_the_accepted_ticket() {
    let mut retained = OpenIec61850GooseArenaLayout::default();
    assert_eq!(
        unsafe { openiec61850_goose_arena_bound_frame_layout(&raw mut retained) },
        0
    );
    let mut storage = [0u64; 640];
    assert!(retained.bytes <= mem::size_of_val(&storage));
    assert!(retained.alignment <= mem::align_of_val(&storage));
    let p = storage.as_mut_ptr().cast();
    let size = retained.bytes;
    assert_eq!(
        unsafe { openiec61850_goose_arena_retained_init(p, size, config(0), 0) },
        0
    );
    let mut identity = frame_config();
    identity.all_data = span(&[]);
    identity.data_entry_count = 0;
    let original = identity;
    let mut reference = *b"LD/LLN0$set";
    identity.data_set = span(&reference);
    assert_eq!(
        unsafe { openiec61850_goose_arena_bind_frame(p, size, identity) },
        0
    );
    reference[0] = b'X';
    identity.data_set = span(&reference);
    assert_eq!(
        unsafe { openiec61850_goose_arena_bind_frame(p, size, identity) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_bind_frame(p, size, original) },
        0
    );
    let prepare_sample = |now, data: &[u8], timestamp| {
        let mut result = OpenIec61850GooseArenaResult::default();
        let sample = OpenIec61850GoosePayload {
            data: span(data),
            count: 1,
            timestamp: [0, 0, 0, timestamp, 0, 0, 0, 0],
        };
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_prepare_retained(p, size, now, 0, sample, &raw mut result)
            },
            0
        );
        result
    };
    let inspect = |ticket| inspect_retained(p, size, ticket);
    let commit = |ticket, sent| {
        assert_eq!(
            unsafe { openiec61850_goose_arena_commit(p, size, ticket, sent) },
            0
        );
    };
    let mut input = [0x83, 1, 0];
    let first = prepare_sample(0, &input, 10);
    input[2] = 0xff;
    assert_eq!(prepare_sample(0, &input, 11), first);
    assert_eq!(inspect(first.ticket), (1, 0, 10, 0));
    flush_retained(p, size, first.ticket);
    let changed = prepare_sample(0, &input, 12);
    assert_eq!(inspect(changed.ticket), (2, 0, 12, 0xff));
    commit(changed.ticket, 0);
    let again = prepare_sample(1, &[0x83, 1, 0], 13);
    assert_eq!(inspect(again.ticket), (1, 1, 10, 0));
    commit(again.ticket, 1);
    let changed = prepare_sample(1, &input, 14);
    commit(changed.ticket, 1);
    let again = prepare_sample(2, &input, 15);
    assert_eq!(inspect(again.ticket), (2, 1, 14, 0xff));
    commit(again.ticket, 1);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, size) }, 0);
}
struct DriverProbe {
    bytes: [u8; 1522],
    length: usize,
    calls: usize,
    same: bool,
}
unsafe extern "C" fn driver_probe(context: *mut c_void, frame: *const u8, length: usize) -> isize {
    let probe = unsafe { &mut *context.cast::<DriverProbe>() };
    if length == 0 || length > probe.bytes.len() {
        return -2;
    }
    let frame = unsafe { core::slice::from_raw_parts(frame, length) };
    if probe.calls == 0 {
        probe.bytes[..length].copy_from_slice(frame);
        probe.length = length;
    } else {
        probe.same &= frame == &probe.bytes[..probe.length];
    }
    probe.calls += 1;
    let length = isize::try_from(length).unwrap_or(0);
    match probe.calls {
        1 => -1,
        2 => length - 1,
        _ => length,
    }
}
fn flush_retained(arena: *mut c_void, size: usize, ticket: u64) {
    let mut driver = DriverProbe {
        bytes: [0; 1522],
        length: 0,
        calls: 0,
        same: true,
    };
    let context = (&raw mut driver).cast();
    let mut workspace = [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS];
    let mut flush = |sent| unsafe {
        openiec61850_goose_arena_flush_bound_frame(
            arena,
            size,
            ticket,
            workspace.as_mut_ptr(),
            workspace.len(),
            Some(driver_probe),
            context,
            sent,
        )
    };
    let mut sent = 77;
    assert_eq!(flush(&raw mut sent), 0);
    assert_eq!(sent, 0);
    sent = 77;
    assert_eq!(flush(&raw mut sent), OPENIEC61850_STATUS_OPERATION_FAILED);
    assert_eq!(sent, 77);
    assert_eq!(flush(&raw mut sent), 0);
    assert_eq!(sent, 1);
    assert_eq!(flush(&raw mut sent), OPENIEC61850_STATUS_INVALID_STATE);
    assert_eq!(driver.calls, 3);
    assert!(driver.same);
}
fn inspect_retained(p: *mut c_void, size: usize, ticket: u64) -> (u32, u32, u8, u8) {
    let mut frame = frame_config();
    frame.all_data = span(&[]);
    frame.data_entry_count = 0;
    let mut scratch = [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS];
    let mut wire = [0; 1522];
    let mut length = 0;
    let wrong_appid = OpenIec61850GoosePublishFrame {
        app_id: frame.app_id + 1,
        ..frame
    };
    let wrong_dataset = OpenIec61850GoosePublishFrame {
        data_set: span(b"LD/LLN0$other"),
        ..frame
    };
    for wrong in [wrong_appid, wrong_dataset] {
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_encode_frame(
                    p,
                    size,
                    ticket,
                    wrong,
                    scratch.as_mut_ptr(),
                    scratch.len(),
                    wire.as_mut_ptr(),
                    wire.len(),
                    &raw mut length,
                )
            },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(length, 0);
        assert_eq!(wire, [0; 1522]);
    }

    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                size,
                ticket,
                frame,
                scratch.as_mut_ptr(),
                scratch.len(),
                wire.as_mut_ptr(),
                wire.len(),
                &raw mut length,
            )
        },
        0
    );
    let mut result = OpenIec61850GooseFrame::default();
    let mut value = OpenIec61850GooseData::default();
    let limits = OpenIec61850GooseDecodeConfig {
        max_frame_octets: 1522,
        max_apdu_octets: 1492,
        max_string_octets: 256,
        max_entries: 256,
        max_data_octets: 1400,
    };
    assert_eq!(
        unsafe {
            openiec61850_goose_decode_frame(
                limits,
                wire.as_ptr(),
                length,
                &raw mut value,
                1,
                &raw mut result,
            )
        },
        0
    );
    (
        result.state_number,
        result.sequence_number,
        result.timestamp[3],
        wire[result.all_data.offset + 2],
    )
}
fn prepare(p: *mut c_void, bytes: usize, now: u64, ttl: u32) -> OpenIec61850GooseArenaResult {
    let mut out = OpenIec61850GooseArenaResult::default();
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, bytes, now, ttl, &raw mut out) },
        0
    );
    out
}

#[test]
fn payload_change_is_due_immediately_and_rollback_preserves_the_previous_state() {
    let mut storage = Storage([0; 4096]);
    let l = layout();
    let p = storage.0.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(0), 0) },
        0
    );
    let old = span(&[0x83, 1, 0]);
    let new = span(&[0x83, 1, 0xff]);
    let empty = span(&[]);
    let prepare_payload = |now, current, accepted, has_accepted| {
        let mut result = OpenIec61850GooseArenaResult::default();
        let status = unsafe {
            openiec61850_goose_arena_prepare_payload(
                p,
                l.bytes,
                now,
                0,
                current,
                accepted,
                has_accepted,
                &raw mut result,
            )
        };
        (status, result)
    };
    let commit =
        |ticket, sent| unsafe { openiec61850_goose_arena_commit(p, l.bytes, ticket, sent) };
    let (status, first) = prepare_payload(0, old, empty, 0);
    assert_eq!(
        (status, first.state_number, first.sequence_number),
        (0, 1, 0)
    );
    assert_eq!(commit(first.ticket, 1), 0);
    let (status, changed) = prepare_payload(0, new, old, 1);
    assert_eq!(
        (
            status,
            changed.due,
            changed.state_number,
            changed.sequence_number
        ),
        (0, 1, 2, 0)
    );
    assert_eq!(prepare_payload(u64::MAX, old, old, 1), (0, changed));
    assert_eq!(commit(changed.ticket, 0), 0);
    let (status, retransmission) = prepare_payload(1, old, old, 1);
    assert_eq!(
        (
            status,
            retransmission.state_number,
            retransmission.sequence_number
        ),
        (0, 1, 1)
    );
    assert_eq!(commit(retransmission.ticket, 1), 0);
    assert_eq!(
        prepare_payload(0, new, old, 1).0,
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    let (status, changed) = prepare_payload(1, new, old, 1);
    assert_eq!(
        (status, changed.state_number, changed.sequence_number),
        (0, 2, 0)
    );
    assert_eq!(commit(changed.ticket, 1), 0);
    let (status, idle) = prepare_payload(1, new, new, 1);
    assert_eq!((status, idle.due), (0, 0));
    assert_eq!(commit(idle.ticket, 0), 0);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}
#[test]
fn caller_curve_retries_tickets_tail_and_reset() {
    let mut storage = Storage([0xa5; 4096]);
    let l = layout();
    let p: *mut c_void = storage.0.as_mut_ptr().cast();
    let mut cfg = config(1);
    cfg.interval_count = 4;
    cfg.intervals_ms[..4].copy_from_slice(&[3, 11, 2, 50]);
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, cfg, 10) },
        0
    );
    for (seq, now, due, ttl) in [
        (0, 10, 13, 9),
        (1, 13, 24, 33),
        (2, 24, 26, 6),
        (3, 26, 76, 150),
        (4, 76, 126, 150),
    ] {
        let first = prepare(p, l.bytes, now, 0);
        assert_eq!(
            (
                first.state_number,
                first.sequence_number,
                first.next_due_ms,
                first.time_allowed_to_live_ms
            ),
            (1, seq, due, ttl)
        );
        assert_eq!(
            (
                first.due,
                first.scheduled,
                first.configuration_revision,
                first.simulation,
                first.needs_commissioning
            ),
            (1, 1, 17, 1, 1)
        );
        assert_eq!(first, prepare(p, l.bytes, 0, 99)); // pending result ignores new time/TTL
        assert_eq!(
            unsafe { openiec61850_goose_arena_state_changed(p, l.bytes, now) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(
            unsafe { openiec61850_goose_arena_commit(p, l.bytes, first.ticket, 0) },
            0
        );
        let second = prepare(p, l.bytes, now, 0);
        assert!(second.ticket > first.ticket);
        assert_eq!(
            unsafe { openiec61850_goose_arena_commit(p, l.bytes, first.ticket, 1) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
        assert_eq!(prepare(p, l.bytes, 0, 0), second);
        assert_eq!(
            unsafe { openiec61850_goose_arena_commit(p, l.bytes, second.ticket, 1) },
            0
        );
        assert_eq!(
            unsafe { openiec61850_goose_arena_commit(p, l.bytes, second.ticket, 1) },
            OPENIEC61850_STATUS_INVALID_STATE
        );
    }
    assert_eq!(
        unsafe { openiec61850_goose_arena_state_changed(p, l.bytes, 77) },
        0
    );
    let changed = prepare(p, l.bytes, 77, 0);
    assert_eq!(
        (
            changed.state_number,
            changed.sequence_number,
            changed.next_due_ms
        ),
        (2, 0, 80)
    );
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
    assert_eq!(
        unsafe { openiec61850_goose_arena_state_changed(p, l.bytes, 77) },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(2), 0) },
        0
    );
    assert_eq!(prepare(p, l.bytes, 0, 7).sequence_number, 0);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}

#[test]
fn idle_clock_transaction_and_manual_errors_preserve_state_and_output() {
    let l = layout();
    let mut storage = Storage([0; 4096]);
    let p: *mut c_void = storage.0.as_mut_ptr().cast();
    let mut cfg = config(0);
    cfg.minimum_interval_ms = 4;
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, cfg, 10) },
        0
    );
    let first = prepare(p, l.bytes, 10, 0);
    assert_eq!((first.time_allowed_to_live_ms, first.next_due_ms), (24, 14)); // original exponential TTL
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, first.ticket, 1) },
        0
    );
    let idle = prepare(p, l.bytes, 13, 0);
    assert_eq!((idle.due, idle.state_number), (0, 0));
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, idle.ticket, 0) },
        0
    );
    let earlier = prepare(p, l.bytes, 12, 0);
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, earlier.ticket, 1) },
        0
    );
    let sentinel = OpenIec61850GooseArenaResult {
        ticket: 99,
        ..Default::default()
    };
    let mut out = sentinel;
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, l.bytes, 11, 0, &raw mut out) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    assert_eq!(out, sentinel);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(2), 10) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, l.bytes, 11, 0, &raw mut out) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(out, sentinel);
    for seq in 0..2 {
        let sent = prepare(p, l.bytes, 10, 7);
        assert_eq!(
            (sent.scheduled, sent.next_due_ms, sent.sequence_number),
            (0, 0, seq)
        );
        assert_eq!(
            unsafe { openiec61850_goose_arena_commit(p, l.bytes, sent.ticket, 1) },
            0
        );
    }
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}

#[test]
fn malformed_configuration_short_storage_and_aliases_write_nothing() {
    let l = layout();
    let mut storage = Storage([0xa5; 4096]);
    let p: *mut c_void = storage.0.as_mut_ptr().cast();
    let baseline = storage.0;
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p.byte_add(1), l.bytes, config(0), 0) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(storage.0, baseline);

    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes - 1, config(0), 0) },
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    for bad in [0, 1, 2, 3, 4, 5, 6, 7] {
        let mut cfg = config(1);
        cfg.interval_count = 1;
        cfg.intervals_ms[0] = 4;
        match bad {
            0 => cfg.abi_version = 0,
            1 => cfg.simulation = 2,
            2 => cfg.interval_count = 33,
            3 => cfg.intervals_ms[1] = 1,
            4 => cfg.intervals_ms[0] = 0,
            5 => cfg.mode = 9,
            6 => cfg.interval_count = 0,
            _ => cfg.time_allowed_to_live_multiplier = 0,
        }
        assert_eq!(
            unsafe { openiec61850_goose_arena_init(p, l.bytes, cfg, 0) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(storage.0, baseline);
    }
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(0), 0) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, l.bytes, 0, 0, p.cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, l.bytes, 0, 0, p.byte_add(1).cast()) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let mut out = OpenIec61850GooseArenaResult::default();
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, l.bytes + 1, 0, 0, &raw mut out) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, 1, 2) },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    let sent = prepare(p, l.bytes, 0, 0);
    assert_eq!(sent.sequence_number, 0);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
    assert!(mem::size_of::<OpenIec61850GooseArenaConfig>() >= 32 * 8);
}

#[test]
fn overflow_refusal_does_not_consume_the_clock_or_sequence() {
    let l = layout();
    let mut storage = Storage([0; 4096]);
    let p: *mut c_void = storage.0.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(0), u64::MAX - 4) },
        0
    );
    let first = prepare(p, l.bytes, u64::MAX - 4, 0);
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, first.ticket, 1) },
        0
    );
    let sentinel = OpenIec61850GooseArenaResult {
        ticket: 99,
        ..Default::default()
    };
    let mut out = sentinel;
    assert_eq!(
        unsafe { openiec61850_goose_arena_prepare(p, l.bytes, u64::MAX, 0, &raw mut out) },
        OPENIEC61850_STATUS_OPERATION_FAILED
    );
    assert_eq!(out, sentinel);
    assert_eq!(
        unsafe { openiec61850_goose_arena_state_changed(p, l.bytes, u64::MAX - 3) },
        0
    );
    let changed = prepare(p, l.bytes, u64::MAX - 3, 0);
    assert_eq!((changed.state_number, changed.sequence_number), (2, 0));
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}

fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}
fn frame_config() -> OpenIec61850GoosePublishFrame {
    OpenIec61850GoosePublishFrame {
        destination: [1, 12, 205, 1, 0, 1],
        source: [2, 0, 0, 0, 0, 1],
        app_id: 1,
        has_vlan: 1,
        vlan_priority: 4,
        vlan_drop_eligible: 1,
        vlan_id: 0,
        control_block_reference: span(b"LD/LLN0$GO$tx"),
        data_set: span(b"LD/LLN0$set"),
        goose_id: span(b"txn"),
        has_goose_id: 1,
        timestamp: [0, 0, 0, 1, 0, 0, 0, 0],
        data_entry_count: 1,
        all_data: span(&[0x83, 1, 0xff]),
    }
}
#[test]
#[allow(
    clippy::too_many_lines,
    reason = "keep one owner transaction and all observable output refusals together"
)]
fn caller_frame_short_retry_and_decode_do_not_commit_the_ticket() {
    let l = layout();
    let mut storage = Storage([0; 4096]);
    let p = storage.0.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(2), 0) },
        0
    );
    let pending = prepare(p, l.bytes, 0, 19);
    let mut workspace = [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS];
    let mut output = [0xa5; 1522];
    let mut required = 77;
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                output.as_mut_ptr(),
                1,
                &raw mut required,
            )
        },
        OPENIEC61850_STATUS_BUFFER_TOO_SMALL
    );
    assert!(required > 26);
    assert_eq!(output, [0xa5; 1522]);
    assert_eq!(prepare(p, l.bytes, 9, 99), pending);
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        },
        0
    );
    let original = output;
    let original_required = required;
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        },
        0
    );
    assert_eq!((output, required), (original, original_required));
    assert!(output[required..].iter().all(|&v| v == 0xa5));
    let mut decoded = OpenIec61850GooseFrame::default();
    let mut entries = [OpenIec61850GooseData::default(); 1];
    assert_eq!(
        unsafe {
            openiec61850_goose_decode_frame(
                OpenIec61850GooseDecodeConfig {
                    max_frame_octets: 1522,
                    max_apdu_octets: 1492,
                    max_string_octets: 256,
                    max_entries: 256,
                    max_data_octets: 1400,
                },
                output.as_ptr(),
                required,
                entries.as_mut_ptr(),
                1,
                &raw mut decoded,
            )
        },
        0
    );
    assert_eq!(
        (
            decoded.state_number,
            decoded.sequence_number,
            decoded.configuration_revision,
            decoded.time_allowed_to_live_ms
        ),
        (1, 0, 17, 19)
    );
    assert_eq!(
        (
            decoded.has_vlan,
            decoded.vlan_id,
            decoded.vlan_priority,
            decoded.vlan_drop_eligible
        ),
        (1, 0, 4, 1)
    );
    assert_eq!(
        (
            decoded.simulation,
            decoded.needs_commissioning,
            decoded.timestamp
        ),
        (1, 1, [0, 0, 0, 1, 0, 0, 0, 0])
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, pending.ticket, 0) },
        0
    );
    let again = prepare(p, l.bytes, 0, 19);
    assert!(again.ticket > pending.ticket);
    let mut sentinel = 77;
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                output.as_mut_ptr(),
                output.len(),
                &raw mut sentinel,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(sentinel, 77);
    assert_eq!(output, original);
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, again.ticket, 1) },
        0
    );
    assert_eq!(prepare(p, l.bytes, 0, 19).sequence_number, 1);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "keep one owner transaction and all observable output refusals together"
)]
fn caller_frame_rejects_aliases_bad_payload_and_profiles_without_output_or_state_changes() {
    let l = layout();
    let mut storage = Storage([0; 4096]);
    let p = storage.0.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(2), 0) },
        0
    );
    let pending = prepare(p, l.bytes, 0, 19);
    let mut workspace = [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS];
    let mut output = [0xa5; 1522];
    let mut required = 77;
    let oversized = [0; 1401];
    for scenario in 0..8 {
        let mut frame = frame_config();
        let expected = match scenario {
            0 => {
                frame.data_entry_count = 2;
                OPENIEC61850_STATUS_MALFORMED_INPUT
            }
            1 => {
                frame.all_data = span(&[0x83, 2, 0]);
                OPENIEC61850_STATUS_MALFORMED_INPUT
            }
            2 => {
                frame.goose_id = span(&[0xff]);
                OPENIEC61850_STATUS_MALFORMED_INPUT
            }
            3 => {
                frame.vlan_id = 4095;
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            }
            4 => {
                frame.vlan_priority = 8;
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            }
            5 => {
                frame.has_vlan = 0;
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            }
            6 => {
                frame.has_goose_id = 0;
                OPENIEC61850_STATUS_INVALID_ARGUMENT
            }
            _ => {
                frame.all_data = span(&oversized);
                OPENIEC61850_STATUS_RESOURCE_LIMIT
            }
        };
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_encode_frame(
                    p,
                    l.bytes,
                    pending.ticket,
                    frame,
                    workspace.as_mut_ptr(),
                    workspace.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    &raw mut required,
                )
            },
            expected
        );
        assert_eq!(required, 77);
        assert_eq!(output, [0xa5; 1522]);
        assert_eq!(prepare(p, l.bytes, 9, 99), pending);
    }
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                workspace.as_mut_ptr(),
                1522,
                &raw mut required,
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                output.as_mut_ptr(),
                output.len(),
                p.cast(),
            )
        },
        OPENIEC61850_STATUS_INVALID_ARGUMENT
    );
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                pending.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len() - 1,
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        },
        OPENIEC61850_STATUS_RESOURCE_LIMIT
    );
    assert_eq!(required, 77);
    assert_eq!(output, [0xa5; 1522]);
    assert_eq!(prepare(p, l.bytes, 0, 19), pending);
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}

#[test]
fn caller_frame_rejects_not_due_and_borrowed_input_overlaps() {
    let l = layout();
    let mut storage = Storage([0; 4096]);
    let p = storage.0.as_mut_ptr().cast();
    assert_eq!(
        unsafe { openiec61850_goose_arena_init(p, l.bytes, config(0), 0) },
        0
    );
    let first = prepare(p, l.bytes, 0, 0);
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, first.ticket, 1) },
        0
    );
    let idle = prepare(p, l.bytes, 0, 0);
    assert_eq!(idle.due, 0);
    let mut workspace = [0; OPENIEC61850_GOOSE_FRAME_WORKSPACE_OCTETS];
    let mut output = [0xa5; 1522];
    let mut required = 77;
    assert_eq!(
        unsafe {
            openiec61850_goose_arena_encode_frame(
                p,
                l.bytes,
                idle.ticket,
                frame_config(),
                workspace.as_mut_ptr(),
                workspace.len(),
                output.as_mut_ptr(),
                output.len(),
                &raw mut required,
            )
        },
        OPENIEC61850_STATUS_INVALID_STATE
    );
    assert_eq!(required, 77);
    assert_eq!(output, [0xa5; 1522]);
    assert_eq!(
        unsafe { openiec61850_goose_arena_commit(p, l.bytes, idle.ticket, 0) },
        0
    );
    assert_eq!(
        unsafe { openiec61850_goose_arena_state_changed(p, l.bytes, 1) },
        0
    );
    let pending = prepare(p, l.bytes, 1, 0);
    for which in 0..4 {
        let mut frame = frame_config();
        let address = match which {
            0 => p.cast_const().cast(),
            1 => workspace.as_ptr(),
            2 => output.as_ptr(),
            _ => core::ptr::from_ref(&required).cast(),
        };
        frame.all_data = OpenIec61850Bytes {
            data: address,
            length: 1,
        };
        assert_eq!(
            unsafe {
                openiec61850_goose_arena_encode_frame(
                    p,
                    l.bytes,
                    pending.ticket,
                    frame,
                    workspace.as_mut_ptr(),
                    workspace.len(),
                    output.as_mut_ptr(),
                    output.len(),
                    &raw mut required,
                )
            },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(required, 77);
        assert_eq!(output, [0xa5; 1522]);
        assert_eq!(prepare(p, l.bytes, 9, 0), pending);
    }
    assert_eq!(unsafe { openiec61850_goose_arena_deinit(p, l.bytes) }, 0);
}
