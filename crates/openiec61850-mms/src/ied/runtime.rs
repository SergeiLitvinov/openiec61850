//! Optional standard-library timer adapter for any executor polling IED Futures.
//! Construction explicitly starts one worker; the protocol/client never starts it implicitly.
use super::asynchronous::IedWake;
use openiec61850_platform::{ByteStream, MonotonicClock, SystemMonotonicClock};
use std::{
    sync::{Arc, Condvar, Mutex},
    task::Waker,
    thread::{self, JoinHandle},
    time::Duration,
};
#[derive(Default)]
struct State {
    registration: Option<(u64, Waker)>,
    stopping: bool,
}
struct Shared {
    state: Mutex<State>,
    changed: Condvar,
}
/// Bounded single-registration timer suitable for local or multithreaded executors.
/// Use a clone of the SAME SystemMonotonicClock used to construct OperationContext.
/// This portable adapter checks transport/cancellation on timer wakes (at most 10 ms requested
/// by the Future adapter). Native runtime readiness implementations can replace it via IedWake.
/// Drop unregisters and joins its sole worker. No request or report queue is created.
pub struct StdIedWake {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}
impl StdIedWake {
    /// Start the explicitly selected timer worker.
    /// # Errors
    /// Operating-system thread creation failure.
    pub fn new(clock: SystemMonotonicClock) -> std::io::Result<Self> {
        let shared = Arc::new(Shared {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        });
        let worker_state = shared.clone();
        let worker = thread::Builder::new()
            .name("iec61850-timer".into())
            .spawn(move || {
                let mut state = worker_state
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    if state.stopping {
                        return;
                    }
                    match state.registration.as_ref() {
                        Some((deadline, _)) if clock.now_ms() >= *deadline => {
                            let Some((_, waker)) = state.registration.take() else {
                                return;
                            };
                            drop(state);
                            waker.wake();
                            state = worker_state
                                .state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        Some((deadline, _)) => {
                            let remaining = deadline.saturating_sub(clock.now_ms()).min(60_000);
                            let (next, _) = worker_state
                                .changed
                                .wait_timeout(state, Duration::from_millis(remaining))
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            state = next;
                        }
                        None => {
                            state = worker_state
                                .changed
                                .wait(state)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                    }
                }
            })?;
        Ok(Self {
            shared,
            worker: Some(worker),
        })
    }
    fn clear(&mut self) {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registration = None;
        self.shared.changed.notify_one();
    }
}
impl<S: ByteStream> IedWake<S> for StdIedWake {
    fn arm(&mut self, _stream: Option<&S>, waker: &Waker, wake_at_ms: u64) {
        self.shared
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .registration = Some((wake_at_ms, waker.clone()));
        self.shared.changed.notify_one();
    }
    fn disarm(&mut self) {
        self.clear();
    }
}
impl Drop for StdIedWake {
    fn drop(&mut self) {
        {
            let mut state = self
                .shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.stopping = true;
            state.registration = None;
        }
        self.shared.changed.notify_one();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openiec61850_platform::StdTcpStream;
    struct Notify(std::sync::mpsc::Sender<()>);
    impl std::task::Wake for Notify {
        fn wake(self: Arc<Self>) {
            let _ = self.0.send(());
        }
    }
    #[test]
    fn timer_replacement_wakes_latest_registration_and_drop_joins() {
        let clock = SystemMonotonicClock::new();
        let mut timer = StdIedWake::new(clock.clone()).unwrap();
        let (old_tx, old_rx) = std::sync::mpsc::channel();
        let (new_tx, new_rx) = std::sync::mpsc::channel();
        let old = Waker::from(Arc::new(Notify(old_tx)));
        let new = Waker::from(Arc::new(Notify(new_tx)));
        <StdIedWake as IedWake<StdTcpStream>>::arm(&mut timer, None, &old, clock.now_ms() + 60_000);
        <StdIedWake as IedWake<StdTcpStream>>::arm(&mut timer, None, &new, clock.now_ms() + 1);
        new_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(old_rx.try_recv().is_err());
        drop(timer);
    }
}
