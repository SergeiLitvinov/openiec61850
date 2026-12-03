//! Public owned polling/blocking/Future APIs against the original separate upstream server.
use super::*;
#[path = "owned/live.rs"]
mod live;
#[path = "owned/multiple.rs"]
mod multiple;
use core::{
    cell::{Cell, RefCell},
    future::Future,
    task::{Context, Poll, Waker},
};
use openiec61850_mms::{
    caller_ied::{lcb::*, rcb::TriggerOptions, settings::*},
    client::MmsClientState,
    ied::{asynchronous::IedWake, lcb::*},
    journal::{JournalQuery, JournalStart, JournalStop},
};
use std::{
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Wake,
};
struct Guard(Rc<Cell<bool>>);
const EVIDENCE: CallerSettingEngineeringEvidence = CallerSettingEngineeringEvidence {
    association_epoch: 9,
    model_version: 3,
};
impl CallerSettingEngineeringGuard for Guard {
    fn evidence(&self) -> Option<CallerSettingEngineeringEvidence> {
        self.0.get().then_some(EVIDENCE)
    }
}
struct ObservedTcp {
    tcp: StdTcpStream,
    current: Rc<Cell<bool>>,
    invalidate: Rc<Cell<bool>>,
}
impl openiec61850_platform::ByteStream for ObservedTcp {
    type Error = openiec61850_platform::TcpError;
    fn peer_metadata(&self) -> openiec61850_platform::PeerMetadata {
        self.tcp.peer_metadata()
    }
    fn receive(
        &mut self,
        out: &mut [u8],
    ) -> Result<openiec61850_platform::ReceiveStatus, Self::Error> {
        let result = self.tcp.receive(out)?;
        if matches!(result,openiec61850_platform::ReceiveStatus::Data(n) if n>0)
            && self.invalidate.get()
        {
            self.current.set(false);
        }
        Ok(result)
    }
    fn transmit(&mut self, b: &[u8]) -> Result<openiec61850_platform::TransmitStatus, Self::Error> {
        self.tcp.transmit(b)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        self.tcp.shutdown_write()
    }
    fn poll_shutdown_write(
        &mut self,
    ) -> Result<openiec61850_platform::ShutdownStatus, Self::Error> {
        self.tcp.poll_shutdown_write()
    }
}
struct FixedClock(u64);
impl MonotonicClock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
struct Signal(AtomicBool);
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}
#[derive(Default)]
struct Timer {
    waker: Option<Waker>,
    deadline: u64,
    arms: usize,
}
struct Runtime(Rc<RefCell<Timer>>);
impl IedWake<ObservedTcp> for Runtime {
    fn arm(&mut self, stream: Option<&ObservedTcp>, waker: &Waker, deadline: u64) {
        assert!(stream.is_some());
        let mut timer = self.0.borrow_mut();
        timer.waker = Some(waker.clone());
        timer.deadline = deadline;
        timer.arms += 1;
    }
    fn disarm(&mut self) {
        self.0.borrow_mut().waker = None;
    }
}
fn run_future<F: Future>(
    future: F,
    timer: &Rc<RefCell<Timer>>,
    context: OperationContext<'_>,
) -> F::Output {
    let signal = Arc::new(Signal(AtomicBool::new(true)));
    let waker = Waker::from(signal.clone());
    let mut cx = Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    loop {
        assert!(context.checkpoint().is_ok());
        if signal.0.swap(false, Ordering::Relaxed)
            && let Poll::Ready(out) = future.as_mut().poll(&mut cx)
        {
            return out;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
        let timer = timer.borrow();
        if context.now_ms() >= timer.deadline
            && let Some(waker) = &timer.waker
        {
            waker.wake_by_ref();
        }
    }
}
fn step(
    session: &mut LcbSession<'_, ObservedTcp>,
    context: OperationContext<'_>,
    binding: &str,
) -> LcbAccepted {
    let event = if binding == "async" {
        let timer = Rc::new(RefCell::new(Timer::default()));
        let mut wake = Runtime(timer.clone());
        let event = run_future(session.next_async(&mut wake, context), &timer, context).unwrap();
        assert!(timer.borrow().arms > 0 && timer.borrow().waker.is_none());
        event
    } else if binding == "blocking" {
        session.next_blocking(context).unwrap()
    } else {
        if session.progress().pending.is_none() {
            session.next(context.now_ms()).unwrap();
        }
        loop {
            match session.poll(context).unwrap() {
                LcbEvent::Progress => {}
                LcbEvent::WouldBlock => std::thread::sleep(std::time::Duration::from_millis(1)),
                event => break event,
            }
        }
    };
    let LcbEvent::Accepted(out) = event else {
        panic!("unexpected report")
    };
    out
}
struct Cancelled;
impl openiec61850_platform::Cancellation for Cancelled {
    fn is_cancelled(&self) -> bool {
        true
    }
}
fn expect_stop(
    session: &mut LcbSession<'_, ObservedTcp>,
    binding: &str,
    context: OperationContext<'_>,
) {
    if binding == "async" {
        let timer = Rc::new(RefCell::new(Timer::default()));
        let mut wake = Runtime(timer.clone());
        if context.checkpoint().is_err() {
            let signal = Waker::from(Arc::new(Signal(AtomicBool::new(false))));
            let mut cx = Context::from_waker(&signal);
            let mut future = std::pin::pin!(session.next_async(&mut wake, context));
            assert!(matches!(future.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        } else {
            assert!(run_future(session.next_async(&mut wake, context), &timer, context).is_err());
        }
        assert!(timer.borrow().waker.is_none());
    } else if binding == "blocking" {
        assert!(session.next_blocking(context).is_err());
    } else {
        loop {
            if session.poll(context).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}
#[allow(
    clippy::too_many_lines,
    reason = "Complete independent before/after-admission stop/drop ownership scenarios"
)]
fn stop(
    session: &mut LcbSession<'_, ObservedTcp>,
    guard: &Guard,
    invalidate: &Rc<Cell<bool>>,
    mode: &str,
    binding: &str,
    context: OperationContext<'_>,
) {
    session.next(context.now_ms()).unwrap();
    match mode {
        "typed-source-after-receive" => {
            invalidate.set(true);
            if binding == "owned" {
                loop {
                    let result = session.poll(context);
                    if !guard.0.get() {
                        assert!(result.is_err(), "stale evidence escaped the receive turn");
                        break;
                    }
                    assert!(result.is_ok());
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            } else {
                expect_stop(session, binding, context);
            }
        }
        "typed-source" => {
            guard.0.set(false);
            expect_stop(session, binding, context);
        }
        "typed-deadline" => {
            let clock = FixedClock(context.deadline_ms());
            expect_stop(
                session,
                binding,
                OperationContext::new(context.deadline_ms(), &clock, &NeverCancel),
            );
        }
        "typed-cancel-token" => {
            let clock = FixedClock(context.now_ms());
            expect_stop(
                session,
                binding,
                OperationContext::new(context.deadline_ms(), &clock, &Cancelled),
            );
        }
        "typed-cancel" if binding == "async" => {
            let mut wake = Runtime(Rc::new(RefCell::new(Timer::default())));
            drop(session.next_async(&mut wake, context));
        }
        "typed-cancel" => session.abandon(),
        "typed-loss" => expect_stop(session, binding, context),
        "typed-cancel-after-send" => {
            if binding == "async" {
                let timer = Rc::new(RefCell::new(Timer::default()));
                let mut wake = Runtime(timer.clone());
                let signal = Waker::from(Arc::new(Signal(AtomicBool::new(false))));
                let mut cx = Context::from_waker(&signal);
                let mut future = Box::pin(session.next_async(&mut wake, context));
                for _ in 0..10 {
                    assert!(future.as_mut().poll(&mut cx).is_pending());
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                drop(future);
                assert!(timer.borrow().waker.is_none());
            } else {
                for _ in 0..10 {
                    assert!(matches!(
                        session.poll(context).unwrap(),
                        LcbEvent::Progress | LcbEvent::WouldBlock
                    ));
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                session.abandon();
            }
        }
        _ => panic!("unknown stop"),
    }
    let p = session.progress();
    let reason = match mode {
        "typed-source" | "typed-source-after-receive" => CallerLcbError::Source,
        "typed-deadline" => CallerLcbError::Deadline,
        "typed-loss" => CallerLcbError::Transport,
        _ => CallerLcbError::Cancelled,
    };
    assert_eq!(
        (
            p.failure,
            p.pending,
            p.admitted,
            p.acknowledged,
            p.succeeded,
            p.uncertain
        ),
        (Some(reason), None, 15, 0, 0, 15)
    );
    assert_eq!(
        p.wire_started,
        if matches!(
            mode,
            "typed-loss" | "typed-cancel-after-send" | "typed-source-after-receive"
        ) {
            15
        } else {
            0
        }
    );
    assert!(matches!(
        session.state(),
        MmsClientState::Disconnected | MmsClientState::Failed
    ));
    assert!(session.transport().is_none());
}
#[test]
#[ignore = "Requires run-lcb-peer-test.py and its pinned public-API peer"]
#[allow(
    clippy::too_many_lines,
    reason = "Independent complete original owned lifecycle, stop and journal workflow"
)]
fn pinned_upstream_owned_lcb() {
    let address: std::net::SocketAddr = std::env::var("OPENIEC61850_LCB_PEER")
        .unwrap()
        .parse()
        .unwrap();
    assert!(address.ip().is_loopback());
    let mode = std::env::var("OPENIEC61850_LCB_MODE").unwrap();
    let binding = std::env::var("OPENIEC61850_LCB_BINDING").unwrap();
    assert!(["owned", "async", "blocking"].contains(&binding.as_str()));
    let clock = SystemMonotonicClock::default();
    let context = OperationContext::new(clock.now_ms() + 15_000, &clock, &NeverCancel);
    let guard = Guard(Rc::new(Cell::new(true)));
    let invalidate = Rc::new(Cell::new(false));
    let driver = ObservedTcp {
        tcp: StdTcpStream::connect(address, context).unwrap(),
        current: guard.0.clone(),
        invalidate: invalidate.clone(),
    };
    let mut client = IedClient::from_stream(driver, IedClientConfig::default(), context).unwrap();
    client.blocking().associate(context).unwrap();
    let reference = LcbReference::new("PeerLD0", "LLN0", "first").unwrap();
    let config = LcbConfiguration::new(
        "PeerLD0/LLN0$alternate",
        "PeerLD0/LLN0$secondlog",
        TriggerOptions::from_wire(0x40).unwrap(),
        if mode == "typed-live-journal" { 0 } else { 250 },
    )
    .unwrap();
    let profile = CallerLcbProfile {
        edition: match mode.as_str() {
            "typed-edition-one" => CallerLcbEdition::One,
            "typed-edition-two" => CallerLcbEdition::Two,
            _ => CallerLcbEdition::TwoOne,
        },
        metadata: true,
        maximum_entry_id: 8,
        time_octets: 6,
        optional_unsupported: None,
    };
    let mut session = match client.into_lcb(
        reference,
        config,
        profile,
        CallerSettingEngineeringBinding::new(&guard, EVIDENCE),
        context.deadline_ms(),
    ) {
        Ok(s) => s,
        Err(e) => panic!("{:?}", e.reason),
    };
    let first = step(&mut session, context, &binding);
    if matches!(mode.as_str(), "typed-two-clients" | "typed-enable-race") {
        assert_eq!(first.progress.enabled, Some(false));
        if mode == "typed-enable-race" {
            multiple::race(session, &guard, address, profile, &binding, context);
        } else {
            multiple::run(session, &guard, address, profile, &binding, context);
        }
        println!(
            "OWNED TYPED LCB PASS binding={binding} mode={mode} original=1 continuity=unknown"
        );
        return;
    }
    if mode == "typed-live-journal" {
        live::run(session, &guard, profile, &binding, address, context);
        println!(
            "OWNED TYPED LCB PASS binding={binding} mode={mode} original=1 continuity=unknown"
        );
        return;
    }
    if mode == "typed-deny-core" {
        assert_eq!(
            first.progress.failure,
            Some(CallerLcbError::Access {
                attribute: CallerLcbAttribute::DataSet,
                code: 3
            })
        );
        assert!(session.transport().is_some());
        let (mut client, p) = session.into_recovery();
        assert_eq!(client.state(), MmsClientState::Ready);
        assert!(!p.mutation_possible);
        guard.0.set(false);
        client.blocking().identify(context).unwrap();
        client.blocking().close(context).unwrap();
        assert!(matches!(
            first.snapshot.unwrap().field(CallerLcbAttribute::DataSet),
            CallerLcbField::Access(3)
        ));
        println!(
            "OWNED TYPED LCB PASS binding={binding} mode={mode} original=1 continuity=unknown"
        );
        return;
    }
    assert_eq!(
        (
            first.progress.phase,
            first.progress.enabled,
            first.progress.configuration_verified
        ),
        (CallerLcbPhase::Ready, Some(mode == "typed-enabled"), false)
    );
    assert_eq!(
        first.progress.metadata_access,
        if mode == "typed-deny-optional" { 4 } else { 0 }
    );
    if mode == "typed-enabled" {
        assert_eq!(
            session.command(CallerLcbCommand::Configure, context.now_ms()),
            Err(CallerLcbError::Enabled)
        );
        session
            .command(CallerLcbCommand::Disable, context.now_ms())
            .unwrap();
        step(&mut session, context, &binding);
        step(&mut session, context, &binding);
    }
    session
        .command(CallerLcbCommand::Configure, context.now_ms())
        .unwrap();
    if matches!(
        mode.as_str(),
        "typed-source"
            | "typed-cancel"
            | "typed-deadline"
            | "typed-loss"
            | "typed-cancel-after-send"
            | "typed-source-after-receive"
            | "typed-cancel-token"
    ) {
        stop(&mut session, &guard, &invalidate, &mode, &binding, context);
    } else {
        let out = step(&mut session, context, &binding);
        if mode == "typed-deny-period" {
            assert_eq!(
                out.progress.failure,
                Some(CallerLcbError::Access {
                    attribute: CallerLcbAttribute::Period,
                    code: 3
                })
            );
            assert_eq!(
                out.writes.unwrap(),
                [
                    WriteResult::Success,
                    WriteResult::Success,
                    WriteResult::Success,
                    WriteResult::Failure(3)
                ]
            );
            assert_eq!(
                (
                    out.progress.acknowledged,
                    out.progress.succeeded,
                    out.progress.uncertain
                ),
                (15, 7, 0)
            );
        } else {
            assert_eq!(out.progress.phase, CallerLcbPhase::VerifyConfiguration);
            assert!(
                step(&mut session, context, &binding)
                    .progress
                    .configuration_verified
            );
            for command in [CallerLcbCommand::Enable, CallerLcbCommand::Disable] {
                session.command(command, context.now_ms()).unwrap();
                step(&mut session, context, &binding);
                let out = step(&mut session, context, &binding);
                assert_eq!(
                    (
                        out.progress.phase,
                        out.progress.enabled,
                        out.progress.uncertain
                    ),
                    (
                        CallerLcbPhase::Ready,
                        Some(command == CallerLcbCommand::Enable),
                        0
                    )
                );
            }
            session
                .command(CallerLcbCommand::Finish, context.now_ms())
                .unwrap();
            let (mut client, p) = session.into_recovery();
            assert_eq!(p.phase, CallerLcbPhase::Complete);
            assert_eq!(client.state(), MmsClientState::Ready);
            guard.0.set(false);
            let begin = [0; 6];
            let end = [0, 0, 7, 208, 0, 0];
            let limits = openiec61850_mms::ied::logs::LogQueryLimits {
                page: openiec61850_mms::journal::JournalLimits {
                    encoding: openiec61850_mms::journal::JournalVariableEncoding::ContextTagged,
                    ..Default::default()
                },
                ..Default::default()
            };
            let records = client
                .blocking()
                .query_log(
                    JournalQuery {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"PeerLD0",
                            item_id: b"LLN0$secondlog",
                        },
                        start: Some(JournalStart::Time(&begin)),
                        stop: Some(JournalStop::Time(&end)),
                        variables: &[],
                        after: None,
                    },
                    limits,
                    context,
                )
                .unwrap();
            assert_eq!(records.len(), usize::from(mode != "typed-empty"));
            client.blocking().close(context).unwrap();
            let observed = first.snapshot.unwrap();
            assert!(
                matches!(observed.field(CallerLcbAttribute::Enabled),CallerLcbField::Value(v) if matches!(v.data(),openiec61850_mms::data::BorrowedData::Boolean(x) if x==(mode=="typed-enabled")))
            );
            println!(
                "OWNED TYPED LCB PASS binding={binding} mode={mode} original=1 continuity=unknown"
            );
            return;
        }
    }
    let (client, p) = session.into_recovery();
    assert!(matches!(
        client.state(),
        MmsClientState::Disconnected | MmsClientState::Failed
    ));
    assert_eq!(p.phase, CallerLcbPhase::Failed);
    println!("OWNED TYPED LCB PASS binding={binding} mode={mode} original=1 continuity=unknown");
}
