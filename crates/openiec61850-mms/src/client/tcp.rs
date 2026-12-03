//! Owned nonblocking TCP bootstrap. ISO 9506-2:2003 Ed.2; PROVISIONAL.
use super::{MmsClient, MmsClientError, StdMmsClient};
use crate::{
    connection::{ClientConnectOptions, MmsClientConnect},
    runner::MmsRunner,
};
use openiec61850_platform::{OperationContext, StdTcpConnect, TcpError};
use std::net::SocketAddr;

/// Owns TCP establishment and a validated, preconfigured initiating runner.
/// No blocking connect, DNS, worker thread, service replay or security fallback occurs.
/// Use a TLS-wrapped connected stream with MmsClientConnect for protected profiles.
pub struct StdMmsClientBootstrap {
    connecting: Option<StdTcpConnect>,
    runner: Option<MmsRunner>,
    deadline: u64,
}
impl StdMmsClientBootstrap {
    /// Validate proposal before creating a socket and begin nonblocking TCP connect.
    /// # Errors
    /// Configuration, cancellation, deadline or initial socket failure.
    pub fn start(
        remote: SocketAddr,
        context: OperationContext<'_>,
        mut runner: MmsRunner,
        options: ClientConnectOptions<'_>,
    ) -> Result<Self, MmsClientError<TcpError>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        runner
            .begin(
                options.calling_tsap,
                options.called_tsap,
                options.tpdu_size_exponent,
            )
            .map_err(MmsClientError::Protocol)?;
        let connecting = StdTcpConnect::start(remote, context).map_err(|e| {
            MmsClientError::Connect(crate::connection::ClientConnectError::Transport(e))
        })?;
        Ok(Self {
            connecting: Some(connecting),
            runner: Some(runner),
            deadline: context.deadline_ms(),
        })
    }
    /// Poll TCP once; hand off an owned MMS client in Connecting state exactly once.
    /// Continue polling that client to finish association. None means TCP is pending.
    /// # Errors
    /// Failures drop all resources. Later polls return AlreadyFailed, including after handoff.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<Option<StdMmsClient>, MmsClientError<TcpError>> {
        let result = match self.connecting.as_mut() {
            None => return Err(MmsClientError::AlreadyFailed),
            Some(connecting) => connecting.poll(context, now_ms),
        };
        match result {
            Ok(None) => Ok(None),
            Ok(Some(stream)) => {
                self.connecting = None;
                let runner = self.runner.take().ok_or(MmsClientError::AlreadyFailed)?;
                Ok(Some(MmsClient::new(MmsClientConnect::prepared(
                    stream,
                    runner,
                    self.deadline,
                ))))
            }
            Err(error) => {
                self.connecting = None;
                self.runner = None;
                Err(MmsClientError::Connect(
                    crate::connection::ClientConnectError::Transport(error),
                ))
            }
        }
    }
}

/// Observable owned IED connection lifecycle for the declared sequential MMS profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IedClientState {
    /// No socket yet, or waiting for the backoff deadline.
    Waiting,
    /// TCP or MMS negotiation is pending.
    Connecting,
    /// The underlying MMS client is associated (possibly Busy or Closing).
    Active,
    /// Explicit close/disconnect, cancellation, exhausted retries or unsafe retry outcome.
    Stopped,
}
/// One poll outcome, with generation identity so IDs from different associations cannot be confused.
#[derive(Debug)]
pub enum IedClientEvent {
    /// Waiting for the next permitted attempt without I/O.
    Waiting {
        /// Absolute monotonic wake-up time.
        until_ms: u64,
    },
    /// Connection establishment progressed or would block.
    Connecting,
    /// A bounded reconnect was scheduled; no service is replayed.
    ReconnectScheduled {
        /// Failure of the previous attempt/association.
        error: MmsClientError<TcpError>,
        /// Absolute monotonic wake-up time.
        until_ms: u64,
    },
    /// Owned MMS event belonging to one association generation.
    Mms {
        /// Zero-based attempt number; never reset on association success.
        generation: u32,
        /// Underlying event.
        event: super::MmsClientEvent,
    },
    /// Terminal without additional I/O.
    Stopped,
}
enum IedPhase {
    Waiting(u64),
    Connecting(Box<StdMmsClientBootstrap>),
    Active(Box<StdMmsClient>),
    Stopped,
}
/// Owns nonblocking TCP, MMS establishment and bounded reconnect scheduling.
///
/// The factory receives each attempt's absolute deadline and must return a fresh initiating
/// runner with that Initiate deadline. Standard COTP selectors are used. This constructor
/// is explicitly unsecured; protected transports use the generic MmsClientConnect boundary.
/// Reconnection restores only an association, never outstanding operations or subscriptions.
/// Errors after state-changing requests or intentional shutdown stop permanently.
/// Retries share the first poll context's absolute overall deadline and a lifetime attempt budget.
/// No loop, sleep, background thread or application callback runs internally except the bounded
/// configuration factory. Access services via client_mut after association.
pub struct IedClient<F> {
    remote: SocketAddr,
    policy: crate::runner::ReconnectPolicy,
    attempt_timeout_ms: u64,
    factory: F,
    phase: IedPhase,
    retries: u32,
    overall_deadline: Option<u64>,
}
impl<F: FnMut(u64) -> Result<MmsRunner, crate::runner::MmsRunnerError<TcpError>>> IedClient<F> {
    /// Construct an explicitly unsecured connection owner without opening a socket.
    /// # Errors
    /// Rejects zero attempt timeout or a retry policy with zero/inverted delays.
    pub fn unsecured(
        remote: SocketAddr,
        policy: crate::runner::ReconnectPolicy,
        attempt_timeout_ms: u64,
        factory: F,
    ) -> Result<Self, &'static str> {
        if attempt_timeout_ms == 0
            || (policy.maximum_attempts != 0
                && (policy.initial_delay == 0 || policy.maximum_delay < policy.initial_delay))
        {
            return Err("invalid IED connection timeout/backoff policy");
        }
        Ok(Self {
            remote,
            policy,
            attempt_timeout_ms,
            factory,
            phase: IedPhase::Waiting(0),
            retries: 0,
            overall_deadline: None,
        })
    }
    /// Current lifecycle; the underlying MMS state gives finer Active details.
    pub fn state(&self) -> IedClientState {
        match &self.phase {
            IedPhase::Waiting(_) => IedClientState::Waiting,
            IedPhase::Connecting(_) => IedClientState::Connecting,
            IedPhase::Active(c) if c.state() == super::MmsClientState::Connecting => {
                IedClientState::Connecting
            }
            IedPhase::Active(_) => IedClientState::Active,
            IedPhase::Stopped => IedClientState::Stopped,
        }
    }
    /// Service access to the current association. No transport/runner is detached.
    pub fn client_mut(&mut self) -> Option<&mut StdMmsClient> {
        match &mut self.phase {
            IedPhase::Active(c) => Some(c),
            _ => None,
        }
    }
    /// Drop pending connection/service immediately and permanently stop retries.
    /// Returns an abandoned invocation ID and its generation, if a request was pending.
    pub fn disconnect(&mut self) -> Option<(u32, u32)> {
        let abandoned = self.client_mut().and_then(StdMmsClient::disconnect);
        self.phase = IedPhase::Stopped;
        abandoned.map(|id| (self.retries, id))
    }
    /// Advance once; provide monotonic milliseconds in the context's clock domain.
    /// # Errors
    /// Global stop, invalid factory output, unsafe retry or exhausted budget is terminal.
    /// A recoverable connection/read failure instead yields ReconnectScheduled.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<IedClientEvent, MmsClientError<TcpError>> {
        if matches!(self.phase, IedPhase::Stopped) {
            return Ok(IedClientEvent::Stopped);
        }
        let deadline = *self.overall_deadline.get_or_insert(context.deadline_ms());
        let context = context.with_deadline(deadline);
        if let Err(stop) = context.checkpoint().and({
            if now >= deadline {
                Err(openiec61850_platform::OperationStop::DeadlineElapsed)
            } else {
                Ok(())
            }
        }) {
            self.phase = IedPhase::Stopped;
            return Err(MmsClientError::Stopped(stop));
        }
        match &mut self.phase {
            IedPhase::Waiting(until) if now < *until => {
                Ok(IedClientEvent::Waiting { until_ms: *until })
            }
            IedPhase::Waiting(_) => {
                let attempt_deadline = now
                    .saturating_add(self.attempt_timeout_ms)
                    .min(deadline)
                    .min(context.deadline_ms());
                let runner = match (self.factory)(attempt_deadline) {
                    Ok(runner) => runner,
                    Err(error) => {
                        self.phase = IedPhase::Stopped;
                        return Err(MmsClientError::Protocol(error));
                    }
                };
                // Bootstrap's original deadline must be the attempt deadline, not the overall one.
                let ctx = context.with_deadline(attempt_deadline);
                match StdMmsClientBootstrap::start(
                    self.remote,
                    ctx,
                    runner,
                    ClientConnectOptions::default(),
                ) {
                    Ok(driver) => {
                        self.phase = IedPhase::Connecting(Box::new(driver));
                        Ok(IedClientEvent::Connecting)
                    }
                    Err(error @ MmsClientError::Protocol(_)) => {
                        self.phase = IedPhase::Stopped;
                        Err(error)
                    }
                    Err(error) => {
                        self.failed(error, crate::runner::RetryClass::ReadOnly, context, now)
                    }
                }
            }
            IedPhase::Connecting(driver) => match driver.poll(context, now) {
                Ok(Some(client)) => {
                    self.phase = IedPhase::Active(Box::new(client));
                    Ok(IedClientEvent::Connecting)
                }
                Ok(None) => Ok(IedClientEvent::Connecting),
                Err(error) => self.failed(error, crate::runner::RetryClass::ReadOnly, context, now),
            },
            IedPhase::Active(client) => {
                let retry_class = retry_class(client);
                match client.poll(context, now) {
                    Ok(event) => {
                        if matches!(
                            event,
                            super::MmsClientEvent::Closed
                                | super::MmsClientEvent::Aborted
                                | super::MmsClientEvent::Disconnected
                        ) {
                            self.phase = IedPhase::Stopped;
                        }
                        Ok(IedClientEvent::Mms {
                            generation: self.retries,
                            event,
                        })
                    }
                    Err(error) => self.failed(error, retry_class, context, now),
                }
            }
            IedPhase::Stopped => unreachable!("checked state"),
        }
    }
    fn failed(
        &mut self,
        error: MmsClientError<TcpError>,
        class: crate::runner::RetryClass,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<IedClientEvent, MmsClientError<TcpError>> {
        self.phase = IedPhase::Stopped;
        if context.checkpoint().is_ok()
            && let crate::runner::ReconnectDecision::ReconnectAfter { delay } =
                self.policy.decide(self.retries, class)
        {
            let until = now.saturating_add(delay);
            if until < self.overall_deadline.expect("first poll deadline")
                && until < context.deadline_ms()
            {
                self.retries += 1;
                self.phase = IedPhase::Waiting(until);
                return Ok(IedClientEvent::ReconnectScheduled {
                    error,
                    until_ms: until,
                });
            }
        }
        Err(error)
    }
}
fn retry_class(client: &StdMmsClient) -> crate::runner::RetryClass {
    use super::services::ServiceOperation as S;
    use super::{MmsClientState, Operation};
    use crate::runner::RetryClass;
    match client.state() {
        MmsClientState::Connecting | MmsClientState::Ready => RetryClass::ReadOnly,
        MmsClientState::Busy => match client.pending.map(|p| p.operation) {
            Some(
                Operation::Read { .. }
                | Operation::Identify
                | Operation::UrcbRead(_)
                | Operation::Service(
                    S::LogicalDevices(_)
                    | S::LogicalNodes(_)
                    | S::VariableNames(_)
                    | S::VariableAttributes(_)
                    | S::DataSetNames(_)
                    | S::DataSetAttributes
                    | S::FileDirectory(_)
                    | S::ReadJournal(_),
                ),
            ) => RetryClass::ReadOnly,
            _ => RetryClass::StateChanging,
        },
        _ => RetryClass::StateChanging,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BitString, InitiateRequest, runner::ReconnectPolicy, stack::MmsStackConfig};
    use openiec61850_platform::{CancellationToken, MonotonicClock, NeverCancel};
    struct Clock;
    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            1
        }
    }
    fn factory(deadline: u64) -> Result<MmsRunner, crate::runner::MmsRunnerError<TcpError>> {
        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        };
        MmsStackConfig::default().unsecured_initiator(
            1,
            InitiateRequest {
                local_detail_calling: None,
                proposed_max_outstanding_calling: 1,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            deadline,
        )
    }
    fn policy() -> ReconnectPolicy {
        ReconnectPolicy {
            maximum_attempts: 2,
            initial_delay: 2,
            maximum_delay: 4,
        }
    }
    #[test]
    fn p0_reconnect_budget_and_deadline_are_fixed() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let mut owner = IedClient::unsecured(address, policy(), 100, factory).unwrap();
        let context = OperationContext::new(1000, &Clock, &NeverCancel);
        let mut now = 1;
        let mut retries = 0;
        let wall_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            assert!(std::time::Instant::now() < wall_deadline);
            match owner.poll(context, now) {
                Ok(IedClientEvent::ReconnectScheduled { until_ms, .. }) => {
                    retries += 1;
                    now = until_ms;
                }
                Err(_) => break,
                Ok(_) => std::thread::yield_now(),
            }
        }
        assert_eq!(retries, 2);
        assert_eq!(owner.state(), IedClientState::Stopped);
        let mut owner = IedClient::unsecured(address, policy(), 100, factory).unwrap();
        let _ = owner.poll(context, 1);
        assert!(matches!(
            owner.poll(OperationContext::new(9000, &Clock, &NeverCancel), 1000),
            Err(MmsClientError::Stopped(_))
        ));
        assert_eq!(owner.state(), IedClientState::Stopped);
    }
    #[test]
    fn p0_cancel_and_disconnect_stop_without_calling_factory() {
        let token = CancellationToken::default();
        token.cancel();
        let mut owner = IedClient::unsecured("127.0.0.1:9".parse().unwrap(), policy(), 100, |_| {
            panic!("must not connect")
        })
        .unwrap();
        assert!(matches!(
            owner.poll(OperationContext::new(1000, &Clock, &token), 1),
            Err(MmsClientError::Stopped(_))
        ));
        assert!(matches!(
            owner
                .poll(OperationContext::new(1000, &Clock, &NeverCancel), 1)
                .unwrap(),
            IedClientEvent::Stopped
        ));
        let mut owner = IedClient::unsecured("127.0.0.1:9".parse().unwrap(), policy(), 100, |_| {
            panic!("must not connect")
        })
        .unwrap();
        assert_eq!(owner.disconnect(), None);
        assert!(matches!(
            owner
                .poll(OperationContext::new(1000, &Clock, &NeverCancel), 1)
                .unwrap(),
            IedClientEvent::Stopped
        ));
    }
}
