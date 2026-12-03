//! Explicit single-thread and owned-worker execution of the same bounded poll loop.
use super::{
    ByteListener, ByteStream, FixedServerApplication, FixedServerEvent, IedServer,
    OperationContext, OperationStop,
};
use openiec61850_platform::{
    Cancellation, CancellationToken, MonotonicClock, SystemMonotonicClock,
};
use std::{
    sync::{
        Arc,
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

/// Scheduling and command admission; execution never starts implicitly on bind.
#[derive(Clone, Copy, Debug)]
pub struct ServerExecution {
    /// Delay between bounded turns; also the maximum idle cancellation observation delay.
    pub turn_interval: Duration,
    /// Pending application commands in an owned worker.
    pub command_capacity: usize,
}
impl Default for ServerExecution {
    fn default() -> Self {
        Self {
            turn_interval: Duration::from_millis(1),
            command_capacity: 64,
        }
    }
}
impl ServerExecution {
    fn validate(self) -> std::io::Result<()> {
        if self.turn_interval > Duration::from_secs(1)
            || self.command_capacity == 0
            || self.command_capacity > 4096
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid server execution bounds",
            ));
        }
        Ok(())
    }
}
/// One bounded application operation executed between network turns, without sharing mutable state.
#[allow(
    type_alias_bounds,
    reason = "IedServer requires a listener at the command boundary"
)]
pub type ServerCommand<L: ByteListener, A> = Box<dyn FnOnce(&mut IedServer<L, A>) + Send + 'static>;
struct RelativeClock<'a>(&'a SystemMonotonicClock, u64);
impl MonotonicClock for RelativeClock<'_> {
    fn now_ms(&self) -> u64 {
        self.1.saturating_add(self.0.now_ms())
    }
}
/// Owns one worker, cancellation and a bounded command queue. Drop requests stop and joins;
/// application callbacks must therefore obey the same bounded-work contract as poll.
pub struct ServerThread<L: ByteListener, A> {
    cancellation: Arc<CancellationToken>,
    commands: SyncSender<ServerCommand<L, A>>,
    handle: Option<JoinHandle<IedServer<L, A>>>,
}
impl<L: ByteListener, A> ServerThread<L, A> {
    /// Try to queue exactly one operation; Full/Disconnected returns ownership to the caller.
    /// # Errors
    /// Returns the unqueued command when the bounded queue is full or the worker stopped.
    pub fn try_command(
        &self,
        command: ServerCommand<L, A>,
    ) -> Result<(), TrySendError<ServerCommand<L, A>>> {
        self.commands.try_send(command)?;
        if let Some(handle) = &self.handle {
            handle.thread().unpark();
        }
        Ok(())
    }
    /// Stop polling; pending commands are discarded without execution.
    pub fn stop(&self) {
        self.cancellation.cancel();
        if let Some(handle) = &self.handle {
            handle.thread().unpark();
        }
    }
    /// Stop and reclaim the complete server on this thread, preserving its connections and model.
    /// The caller can continue external polling or perform a graceful shutdown.
    /// # Errors
    /// Returns the worker panic payload; a panic is never silently converted into success.
    pub fn join(mut self) -> thread::Result<IedServer<L, A>> {
        self.stop();
        match self.handle.take() {
            Some(handle) => handle.join(),
            None => Err(Box::new("worker handle unavailable")),
        }
    }
}
impl<L: ByteListener, A> Drop for ServerThread<L, A> {
    fn drop(&mut self) {
        self.stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}
impl<L: ByteListener, A: FixedServerApplication<L::Stream>> IedServer<L, A> {
    /// Run the existing poll state machine on the caller's thread until cancellation/deadline.
    /// Event callbacks and application commands must return promptly; no runtime is created.
    /// # Errors
    /// Invalid scheduling options; cancellation/deadline is returned as the normal stop reason.
    pub fn run_single_threaded(
        &mut self,
        context: OperationContext<'_>,
        clock: &dyn MonotonicClock,
        execution: ServerExecution,
        mut event: impl FnMut(&mut Self, FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error>),
    ) -> std::io::Result<OperationStop> {
        execution.validate()?;
        loop {
            match self.poll(context, clock.now_ms()) {
                Ok(value) => event(self, value),
                Err(stop) => return Ok(stop),
            }
            if execution.turn_interval.is_zero() {
                thread::yield_now();
            } else {
                thread::sleep(execution.turn_interval);
            }
        }
    }
    /// Move the server into one explicitly requested worker. Every turn handles at most one
    /// queued command and one network/lifecycle poll. No automatic reconnect or replay occurs.
    /// # Errors
    /// Invalid execution bounds or inability to create the worker thread.
    pub fn spawn(
        mut self,
        execution: ServerExecution,
        mut event: impl FnMut(&mut Self, FixedServerEvent<L::Error, <L::Stream as ByteStream>::Error>)
        + Send
        + 'static,
    ) -> std::io::Result<ServerThread<L, A>>
    where
        Self: Send + 'static,
        L: 'static,
        A: 'static,
    {
        execution.validate()?;
        let cancellation = Arc::new(CancellationToken::default());
        let token = Arc::clone(&cancellation);
        let (commands, receiver) =
            mpsc::sync_channel::<ServerCommand<L, A>>(execution.command_capacity);
        let handle = thread::Builder::new()
            .name("iec61850-server".into())
            .spawn(move || {
                let clock = SystemMonotonicClock::new();
                let base = self.model().current_time();
                let clock = RelativeClock(&clock, base);
                let context = OperationContext::new(u64::MAX, &clock, token.as_ref());
                while !token.is_cancelled() {
                    if let Ok(command) = receiver.try_recv() {
                        if token.is_cancelled() {
                            break;
                        }
                        command(&mut self);
                    }
                    match self.poll(context, clock.now_ms()) {
                        Ok(value) => event(&mut self, value),
                        Err(_) => break,
                    }
                    if execution.turn_interval.is_zero() {
                        thread::yield_now();
                    } else {
                        thread::park_timeout(execution.turn_interval);
                    }
                }
                self
            })?;
        Ok(ServerThread {
            cancellation,
            commands,
            handle: Some(handle),
        })
    }
}
