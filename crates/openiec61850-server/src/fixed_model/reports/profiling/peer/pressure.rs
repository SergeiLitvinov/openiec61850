//! Real loopback peer with deterministic send denial and short-write fault injection.
use super::{Application, Process, limits, prepared_model};
use crate::{IedServer, fixed_server::FixedMmsServer};
use openiec61850_mms::{connection::MmsListener, data::Data};
use openiec61850_platform::{
    AcceptStatus, ByteListener, ByteStream, CancellationToken, MonotonicClock, NeverCancel,
    OperationContext, OperationStop, PeerMetadata, ReceiveStatus, StdTcpListener, StdTcpStream,
    SystemMonotonicClock, TcpError, TransmitStatus,
};
use std::{
    cell::{Cell, RefCell},
    process::{Command, Stdio},
    rc::Rc,
    time::{Duration, Instant},
};

#[derive(Default)]
struct Gate {
    kernel_only: bool,
    budget: bool,
    max_poll_ns: Cell<u128>,
    max_requested: Cell<usize>,
    kernel_blocks: Cell<u64>,
    blocked: Cell<bool>,
    blocked_calls: Cell<u64>,
    partial_calls: Cell<u64>,
    received: RefCell<Vec<u64>>,
}
struct Listener {
    inner: StdTcpListener,
    gate: Rc<Gate>,
}
struct Stream {
    inner: StdTcpStream,
    gate: Rc<Gate>,
    index: usize,
}
impl ByteListener for Listener {
    type Error = TcpError;
    type Stream = Stream;
    fn local_address(&self) -> Option<std::net::SocketAddr> {
        self.inner.local_address()
    }
    fn accept(&self) -> Result<AcceptStatus<Stream>, TcpError> {
        Ok(match self.inner.accept()? {
            AcceptStatus::Accepted(inner) => {
                if self.gate.kernel_only {
                    assert!(inner.set_send_buffer_size(0).is_err());
                    assert!(inner.set_send_buffer_size(usize::MAX).is_err());
                    let effective = inner.set_send_buffer_size(16 * 1024)?;
                    assert!(effective > 0);
                    println!("TCP send buffer bytes={effective}");
                }
                let index = self.gate.received.borrow().len();
                self.gate.received.borrow_mut().push(0);
                AcceptStatus::Accepted(Stream {
                    inner,
                    gate: self.gate.clone(),
                    index,
                })
            }
            AcceptStatus::WouldBlock => AcceptStatus::WouldBlock,
        })
    }
}
impl ByteStream for Stream {
    type Error = TcpError;
    fn peer_metadata(&self) -> PeerMetadata {
        self.inner.peer_metadata()
    }
    fn receive(&mut self, bytes: &mut [u8]) -> Result<ReceiveStatus, TcpError> {
        self.gate.received.borrow_mut()[self.index] += 1;
        self.inner.receive(bytes)
    }
    fn transmit(&mut self, bytes: &[u8]) -> Result<TransmitStatus, TcpError> {
        if self.gate.kernel_only {
            let result = self.inner.transmit(bytes)?;
            if result == TransmitStatus::WouldBlock {
                self.gate
                    .kernel_blocks
                    .set(self.gate.kernel_blocks.get() + 1);
            }
            return Ok(result);
        }
        if self.gate.blocked.get() {
            self.gate
                .blocked_calls
                .set(self.gate.blocked_calls.get() + 1);
            return Ok(TransmitStatus::WouldBlock);
        }
        // Keep a real TCP transport and unchanged bytes. Only the driver's accepted
        // prefix is restricted, exercising retention across partial writes as well.
        let count = bytes.len().min(31);
        if count < bytes.len() {
            self.gate
                .partial_calls
                .set(self.gate.partial_calls.get() + 1);
        }
        self.inner.transmit(&bytes[..count])
    }
    fn shutdown_write(&mut self) -> Result<(), TcpError> {
        self.inner.shutdown_write()
    }
}
type Server = IedServer<Listener, Application>;

impl Gate {
    fn poll(
        &self,
        server: &mut Server,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<crate::fixed_server::FixedServerEvent<TcpError, TcpError>, OperationStop> {
        if !self.budget {
            return server.poll(context, now);
        }
        let (event, ns, _, requested) =
            openiec61850_alloc_profile::measure(|| server.poll(context, now));
        self.max_poll_ns.set(self.max_poll_ns.get().max(ns));
        self.max_requested
            .set(self.max_requested.get().max(requested));
        event
    }
}

fn held_frame(
    server: &mut Server,
    gate: &Gate,
    fresh: bool,
    now: u64,
    clock: &SystemMonotonicClock,
) {
    let original = server.model().reports[0]
        .pending
        .as_ref()
        .unwrap()
        .bytes
        .clone();
    assert_eq!(
        server.model().reports[0].pending.as_ref().unwrap().fresh,
        fresh
    );
    // Peer connects the observer first; accepted-stream indices are therefore the
    // same order as the server's monotonically allocated association identifiers.
    let owner = server.model().reports[0].core.owner().unwrap();
    let index = usize::try_from(owner.0 - 1).unwrap();
    let reads = gate.received.borrow()[index];
    let sequence = server.model().reports[0]
        .core
        .engine()
        .next_sequence_number();
    let emitted = server.model().reports[0].profile_emitted;
    let context = OperationContext::new(60_000, clock, &NeverCancel);
    let cancel = CancellationToken::default();
    cancel.cancel();
    assert!(matches!(
        gate.poll(server, OperationContext::new(60_000, clock, &cancel), now),
        Err(OperationStop::Cancelled)
    ));
    assert!(matches!(
        gate.poll(server, OperationContext::new(0, clock, &NeverCancel), now),
        Err(OperationStop::DeadlineElapsed)
    ));
    let reference = openiec61850_mms::data_reference::DataReference::parse(
        "ILD0/LLN0.Mod.stVal",
        "ST".parse().unwrap(),
        256,
    )
    .unwrap();
    assert_eq!(
        server
            .update_value(&reference, &Data::Boolean(true))
            .unwrap(),
        openiec61850_mms::variable_access::WriteResult::Success
    );
    let count = server.model().reports[0].core.engine().profile_pending();
    for _ in 0..32 {
        gate.poll(server, context, clock.now_ms()).unwrap();
        let report = &server.model().reports[0];
        assert_eq!(report.pending.as_ref().unwrap().bytes, original);
        assert_eq!(report.core.owner(), Some(owner));
        assert_eq!(report.core.engine().next_sequence_number(), sequence);
        assert_eq!(report.core.engine().profile_pending(), count);
        assert_eq!(report.profile_emitted, emitted);
        assert_eq!(gate.received.borrow()[index], reads);
    }
}

fn spawn(
    server: &Server,
    history: usize,
    pending: usize,
    kernel_only: bool,
    budget: bool,
) -> Process {
    let peer = std::env::var_os("OPENIEC61850_OWNED_REPORT_CLIENT")
        .expect("explicit peer executable required");
    Process(Some(
        Command::new(peer)
            .args([
                server.local_address().unwrap().port().to_string(),
                if budget {
                    "--budget"
                } else if kernel_only {
                    "--kernel"
                } else {
                    "--pressure"
                }
                .into(),
                history.to_string(),
                pending.to_string(),
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ))
}

fn replace_peer(
    server: &mut Server,
    gate: &Gate,
    child: &mut Process,
    history: usize,
    pending: usize,
    clock: &SystemMonotonicClock,
) -> u64 {
    child.0.as_mut().unwrap().kill().unwrap();
    let lost = child.0.take().unwrap().wait_with_output().unwrap();
    assert!(
        !lost.status.success(),
        "the interrupted consumer cannot count as a passing run"
    );
    gate.blocked.set(false);
    let stop = Instant::now() + Duration::from_secs(5);
    let context = OperationContext::new(60_000, clock, &NeverCancel);
    let mut closed = 0;
    while server.usage().connections != 0 {
        assert!(Instant::now() < stop, "actual socket loss was not detected");
        if let crate::fixed_server::FixedServerEvent::Closed {
            release_requested,
            reason,
            ..
        } = gate.poll(server, context, clock.now_ms()).unwrap()
        {
            assert!(!release_requested);
            assert!(matches!(
                reason,
                crate::fixed_server::FixedServerClose::Connection(
                    crate::connection_set::ConnectionClosed::Failed(_)
                        | crate::connection_set::ConnectionClosed::EndOfStream
                )
            ));
            closed += 1;
        }
        std::thread::yield_now();
    }
    assert_eq!(closed, 2);
    let report = &server.model().reports[0];
    assert!(report.pending.is_none());
    assert_eq!(report.core.owner(), None);
    assert_eq!(
        report.buffered.profile_records() + report.core.engine().profile_pending(),
        history + pending + usize::from(!gate.kernel_only)
    );
    let previous = report.profile_emitted;
    *child = spawn(server, history, pending, gate.kernel_only, gate.budget);
    previous
}

#[allow(
    clippy::too_many_lines,
    reason = "One fixture verifies the full lifecycle with the same retained state"
)]
#[allow(clippy::fn_params_excessive_bools, reason = "Independent flags")]
fn run(fresh: bool, disconnect: bool, kernel_only: bool, budget: bool) {
    let (history, pending) = if fresh { (1024, 16384) } else { (16384, 1024) };
    let gate = Rc::new(Gate {
        kernel_only,
        budget,
        ..Gate::default()
    });
    let listener = Listener {
        inner: StdTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
        gate: gate.clone(),
    };
    let mut server = IedServer::from_fixed(
        FixedMmsServer::new(
            MmsListener::new(listener),
            prepared_model(history, pending),
            Application,
            limits(),
        )
        .unwrap(),
    );
    let mut child = spawn(&server, history, pending, kernel_only, false);
    let clock = SystemMonotonicClock::new();
    let context =
        OperationContext::new(if budget { 120_000 } else { 60_000 }, &clock, &NeverCancel);
    let deadline = Instant::now() + Duration::from_secs(if budget { 120 } else { 60 });
    let mut armed = false;
    let mut verified = false;
    let mut partial_before_release = 0;
    let mut previous_admitted = 0;
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        let now = clock.now_ms();
        assert!(
            Instant::now() < deadline && now < context.deadline_ms(),
            "pressure fixture stalled: fresh={fresh} disconnect={disconnect} armed={armed} \
             verified={verified} previous_admitted={previous_admitted} emitted={} pending={} connections={}",
            server.model().reports[0].profile_emitted,
            server.model().reports[0].core.engine().profile_pending(),
            server.usage().connections,
        );
        server.model_mut().set_utc_time(super::load::utc(now));
        gate.poll(&mut server, context, now).unwrap();
        let report = &server.model().reports[0];
        if kernel_only && disconnect && !verified && gate.kernel_blocks.get() > 0 {
            assert!(report.profile_emitted > 0);
            assert_eq!(report.core.engine().profile_pending(), pending);
            previous_admitted =
                replace_peer(&mut server, &gate, &mut child, history, pending, &clock);
            verified = true;
            continue;
        }
        if !kernel_only
            && !armed
            && report.profile_emitted > 0
            && (!fresh || report.core.engine().profile_pending() < pending)
        {
            gate.blocked.set(true);
            armed = true;
        }
        if armed && !verified && report.pending.is_some() {
            held_frame(&mut server, &gate, fresh, now, &clock);
            partial_before_release = gate.partial_calls.get();
            gate.blocked.set(false);
            verified = true;
            if disconnect {
                previous_admitted =
                    replace_peer(&mut server, &gate, &mut child, history, pending, &clock);
            }
        }
        std::thread::yield_now();
    }
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    if kernel_only {
        assert!(
            gate.kernel_blocks.get() > 0,
            "kernel saturation was not observed"
        );
    } else {
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            verified,
            "send pressure must be observed, never inferred from a sleep"
        );
        assert!(gate.blocked_calls.get() > 0 && gate.partial_calls.get() > partial_before_release);
    }
    for _ in 0..8 {
        gate.poll(&mut server, context, clock.now_ms()).unwrap();
    }
    let report = &server.model().reports[0];
    assert_eq!(
        report.profile_emitted,
        previous_admitted
            + u64::try_from(history + pending + if kernel_only { 5 } else { 6 }).unwrap()
    );
    assert_eq!(report.core.engine().profile_pending(), 0);
    assert_eq!(report.buffered.profile_records(), 16384);
    assert_eq!(server.usage().connections, 0);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("UPSTREAM OWNED LOAD PASS"));
    if kernel_only {
        assert_eq!(verified, disconnect);
        println!(
            "{text}OWNED KERNEL PASS reconnect={disconnect} prior={previous_admitted} blocked={} frames={}",
            gate.kernel_blocks.get(),
            report.profile_emitted
        );
        return;
    }
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    if budget {
        assert!(text.contains("BUDGET CLIENT cycles=12 "));
        let peak = super::budget::peak_resident_bytes();
        let max_poll_ns = gate.max_poll_ns.get();
        let max_requested = gate.max_requested.get();
        println!(
            "BUDGET HOST fresh={} max_poll_ns={max_poll_ns} max_requested={max_requested} peak_resident={peak}",
            u8::from(fresh)
        );
        assert!(max_poll_ns <= 100_000_000 && max_requested <= 4 * 1024 * 1024);
        assert!((1..=128 * 1024 * 1024).contains(&peak));
    }
    if disconnect {
        println!(
            "{text}OWNED LOSS PASS fresh={} previous_admitted={previous_admitted} frames={} slots_released=1 pending_cleared=1 replay_all=1",
            u8::from(fresh),
            report.profile_emitted
        );
        return;
    }
    println!(
        "{text}OWNED PRESSURE PASS fresh={} blocked={} partial={} appended=1 preserved=32 reads_held=1 cancellation=1 deadline=1 frames={}",
        u8::from(fresh),
        gate.blocked_calls.get(),
        gate.partial_calls.get(),
        report.profile_emitted
    );
}

#[test]
#[ignore = "Independent pinned upstream pressure consumer; run run-owned-report-peer-test.py --pressure"]
fn pinned_upstream_owned_report_pressure() {
    run(false, false, false, false);
    run(true, false, false, false);
}

#[test]
#[ignore = "Independent pinned upstream process-loss recovery; run run-owned-report-peer-test.py --disconnect"]
fn pinned_upstream_owned_report_disconnect() {
    run(false, true, false, false);
    run(true, true, false, false);
}

#[test]
#[ignore = "Independent TCP peer; run run-owned-report-peer-test.py --kernel"]
fn pinned_upstream_owned_report_kernel() {
    run(false, false, true, false);
    run(false, true, true, false);
}

#[cfg(any(target_os = "windows", target_os = "linux"))]
#[test]
#[ignore = "Release host budget with pinned upstream; run run-owned-report-peer-test.py --budgets --release"]
fn pinned_upstream_owned_report_budgets() {
    run(false, true, false, true);
    run(true, true, false, true);
}
