//! Full TCP drain with an independent peer, second-client services and cooperative stops.
use super::{Process, server};
use openiec61850_alloc_profile::measure;
use openiec61850_platform::{
    CancellationToken, MonotonicClock, NeverCancel, OperationContext, OperationStop,
    SystemMonotonicClock,
};
use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Default)]
struct Samples {
    elapsed_us: u128,
    turns: u64,
    emitted: u64,
    pending_wait_turns: u64,
    poll: Vec<u128>,
    emitting: Vec<u128>,
    cancel: Vec<u128>,
    allocations: usize,
    requested: usize,
    all_allocations: usize,
    all_requested: usize,
}
fn percentile(values: &mut [u128], numerator: usize) -> u128 {
    values.sort_unstable();
    values
        .get(
            values
                .len()
                .saturating_mul(numerator)
                .div_ceil(100)
                .saturating_sub(1),
        )
        .copied()
        .unwrap_or(0)
}
pub(super) fn utc(now: u64) -> [u8; 8] {
    openiec61850_mms::iec_values::IecUtcTime::from_unix_milliseconds(
        0x6500_0000_u64 * 1000 + now,
        0x20,
        openiec61850_mms::iec_values::UtcRounding::Ceiling,
    )
    .unwrap()
    .raw()
}

fn cancel_probe(
    server: &mut crate::StdIedServer<super::Application>,
    context: OperationContext<'_>,
    now: u64,
) -> u128 {
    let snapshot = |server: &crate::StdIedServer<super::Application>| {
        let report = &server.model().reports[0];
        (
            server.usage(),
            report.profile_emitted,
            report.core.engine().profile_pending(),
            report.core.engine().next_sequence_number(),
            report.core.engine().has_buffer_overflow(),
            report.core.owner(),
            report.buffered.entry_id,
            report.buffered.time,
            report.buffered.profile_records(),
            report.pending.is_some(),
        )
    };
    let before = snapshot(server);
    let (result, ns, calls, bytes) = measure(|| server.poll(context, now));
    assert!(matches!(result, Err(OperationStop::Cancelled)));
    assert_eq!(snapshot(server), before);
    assert_eq!((calls, bytes), (0, 0));
    ns
}

fn drive(
    server: &mut crate::StdIedServer<super::Application>,
    child: &mut Process,
    history: usize,
    pending: usize,
) -> Samples {
    let clock = SystemMonotonicClock::new();
    let context = OperationContext::new(60_000, &clock, &NeverCancel);
    let cancellation = CancellationToken::default();
    cancellation.cancel();
    let canceled = OperationContext::new(60_000, &clock, &cancellation);
    let mut samples = Samples::default();
    let start = Instant::now();
    let stop = start + Duration::from_secs(60);
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < stop,
            "owned TCP load deadline h={history} p={pending}"
        );
        let now = clock.now_ms();
        server.model_mut().set_utc_time(utc(now));
        if samples.turns.is_multiple_of(257) {
            samples.cancel.push(cancel_probe(server, canceled, now));
        }
        let before = server.model().reports[0].profile_emitted;
        let (event, ns, calls, bytes) = measure(|| server.poll(context, now));
        event.unwrap();
        let emitted = server.model().reports[0].profile_emitted - before;
        samples.turns += 1;
        samples.emitted += emitted;
        samples.poll.push(ns);
        samples.all_allocations += calls;
        samples.all_requested += bytes;
        if emitted != 0 {
            samples.emitting.push(ns);
            samples.allocations += calls;
            samples.requested += bytes;
        }
        samples.pending_wait_turns += u64::from(server.model().reports[0].pending.is_some());
        std::thread::yield_now();
    }
    samples.elapsed_us = start.elapsed().as_micros();
    // Drain final release/EOF lifecycle work after the client has exited.
    for _ in 0..8 {
        server.poll(context, clock.now_ms()).unwrap();
    }
    samples
}

fn run(history: usize, pending: usize, repeat: usize) {
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT")
        .expect("explicit peer executable required");
    let mut server = server(history, pending);
    let mut child = Process(Some(
        Command::new(peer)
            .args([
                server.local_address().unwrap().port().to_string(),
                "--load".into(),
                history.to_string(),
                pending.to_string(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let samples = drive(&mut server, &mut child, history, pending);
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("UPSTREAM OWNED LOAD PASS"));
    let retained = (history + pending + 1).min(16384);
    assert_eq!(server.model().reports[0].core.engine().profile_pending(), 0);
    assert_eq!(
        server.model().reports[0].buffered.profile_records(),
        retained
    );
    assert_eq!(
        samples.emitted,
        u64::try_from(history + pending + 5).unwrap()
    );
    assert_eq!(server.usage().connections, 0);
    assert_ne!(samples.cancel.len(), 0);
    emit_result(&text, history, pending, repeat, retained, samples);
}
fn emit_result(
    text: &str,
    history: usize,
    pending: usize,
    repeat: usize,
    retained: usize,
    mut samples: Samples,
) {
    let elapsed = samples.elapsed_us;
    println!(
        "{text}OWNED_LOAD_RESULT history={history} pending={pending} repeat={repeat} debug={} elapsed_us={elapsed} turns={} frames={} retained={retained} pending_wait_turns={} poll_p50_ns={} poll_p99_ns={} poll_max_ns={} emit_p50_ns={} emit_p99_ns={} emit_max_ns={} cancel_calls={} cancel_max_ns={} emit_allocations={} emit_requested_bytes={} all_allocations={} all_requested_bytes={}",
        u8::from(cfg!(debug_assertions)),
        samples.turns,
        samples.emitted,
        samples.pending_wait_turns,
        percentile(&mut samples.poll, 50),
        percentile(&mut samples.poll, 99),
        percentile(&mut samples.poll, 100),
        percentile(&mut samples.emitting, 50),
        percentile(&mut samples.emitting, 99),
        percentile(&mut samples.emitting, 100),
        samples.cancel.len(),
        percentile(&mut samples.cancel, 100),
        samples.allocations,
        samples.requested,
        samples.all_allocations,
        samples.all_requested
    );
}

#[test]
#[ignore = "Opt-in repeated full TCP drain/cancellation load; run run-owned-report-peer-test.py --load"]
fn pinned_upstream_owned_report_load() {
    let repeats = std::env::var("OPENIEC61850_OWNED_REPORT_REPEATS")
        .unwrap_or_else(|_| "3".into())
        .parse::<usize>()
        .unwrap();
    assert!((1..=10).contains(&repeats));
    for history in [8, 1024, 16384] {
        for pending in [8, 1024, 16384] {
            for repeat in 0..repeats {
                run(history, pending, repeat);
            }
        }
    }
}

#[test]
fn percentile_uses_observed_samples_without_interpolation_or_empty_panics() {
    assert_eq!(percentile(&mut [], 99), 0);
    let mut values = [900, 100, 200, 300];
    assert_eq!(percentile(&mut values, 50), 200);
    assert_eq!(percentile(&mut values, 99), 900);
    assert_eq!(percentile(&mut values, 100), 900);
}
