//! Application connection configuration; callers do not construct protocol runners.

use super::IedClient;
#[cfg(feature = "std")]
use super::blocking::IedError;
#[cfg(feature = "std")]
use crate::client::tcp::StdMmsClientBootstrap;
use crate::{
    BitString, InitiateRequest, client::MmsClientError, connection::ClientConnectOptions,
    runner::MmsRunner, stack::MmsStackConfig, variable_access::VariableAccessLimits,
};
use openiec61850_platform::{ByteStream, OperationContext};
#[cfg(feature = "std")]
use openiec61850_platform::{StdTcpStream, TcpError};
#[cfg(feature = "std")]
use std::{net::SocketAddr, time::Duration};

/// Declared bounded sequential IED client profile. ACSE authentication is not enabled here;
/// required TLS is provided by the owned ByteStream and never silently selected/downgraded.
#[derive(Clone, Copy, Debug)]
pub struct IedClientConfig<'a> {
    /// Transport, reassembly and MMS bounds.
    pub stack: MmsStackConfig,
    /// COTP TSAPs and TPDU size.
    pub connection: ClientConnectOptions<'a>,
    /// Typed value/selection bounds.
    pub values: VariableAccessLimits,
    /// COTP local reference, nonzero.
    pub local_reference: u16,
    /// Proposed maximum nested value depth.
    pub nesting_level: u16,
    /// MMS 85-bit service bitmap; last three padding bits must be zero.
    /// Default includes the implemented client families, InformationReport and reverse upload.
    pub services: [u8; 11],
}
impl Default for IedClientConfig<'_> {
    fn default() -> Self {
        let mut stack = MmsStackConfig::default();
        // Leave room for Presentation and Session inside the 64 KiB TSDU bound.
        stack.mms.max_pdu_size = 65_000;
        Self {
            stack,
            connection: ClientConnectOptions {
                tpdu_size_exponent: Some(10),
                ..ClientConnectOptions::default()
            },
            values: VariableAccessLimits::default(),
            local_reference: 1,
            nesting_level: 16,
            services: [0x6e, 0x1c, 0, 0, 0, 0x02, 0, 0, 0x40, 0xfd, 0],
        }
    }
}
impl IedClientConfig<'_> {
    fn runner<E>(&self, deadline: u64) -> Result<MmsRunner, MmsClientError<E>> {
        if self.local_reference == 0 || self.nesting_level == 0 || self.services[10] & 7 != 0 {
            return Err(MmsClientError::Protocol(
                crate::runner::MmsRunnerError::UnexpectedState,
            ));
        }
        let pdu = u32::try_from(self.stack.mms.max_pdu_size).map_err(|_| {
            MmsClientError::Protocol(crate::runner::MmsRunnerError::UnexpectedState)
        })?;
        self.stack
            .unsecured_initiator(
                self.local_reference,
                InitiateRequest {
                    local_detail_calling: Some(pdu),
                    proposed_max_outstanding_calling: 1,
                    proposed_max_outstanding_called: 1,
                    proposed_nesting_level: Some(self.nesting_level),
                    proposed_version: 1,
                    proposed_parameter_cbb: BitString {
                        unused_bits: 4,
                        bytes: &[0xf0],
                    },
                    services_supported_calling: BitString {
                        unused_bits: 3,
                        bytes: &self.services,
                    },
                },
                deadline,
            )
            .map_err(MmsClientError::Protocol)
    }
}
impl<S: ByteStream> IedClient<S> {
    /// Start association over a caller-selected connected transport, including required TLS.
    /// Finish using poll, blocking().associate or asynchronous(...).associate.
    /// # Errors
    /// Invalid profile, cancellation, deadline or association configuration failure.
    pub fn from_stream(
        stream: S,
        config: IedClientConfig<'_>,
        context: OperationContext<'_>,
    ) -> Result<Self, MmsClientError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let runner = config.runner(context.deadline_ms())?;
        Self::connect(
            stream,
            runner,
            config.connection,
            config.values,
            context.deadline_ms(),
        )
    }
}
/// Nonblocking unsecured TCP bootstrap, returning an owned client in Connecting state once.
/// DNS and transport fallback are intentionally not part of this explicit-address API.
#[cfg(feature = "std")]
pub struct IedClientBootstrap {
    inner: StdMmsClientBootstrap,
    values: VariableAccessLimits,
}
#[cfg(feature = "std")]
impl IedClientBootstrap {
    /// Begin explicit unsecured TCP connection with application-level configuration.
    /// # Errors
    /// Profile, socket, cancellation or deadline failure.
    pub fn unsecured(
        remote: SocketAddr,
        config: IedClientConfig<'_>,
        context: OperationContext<'_>,
    ) -> Result<Self, MmsClientError<TcpError>> {
        let runner = config.runner(context.deadline_ms())?;
        Ok(Self {
            inner: StdMmsClientBootstrap::start(remote, context, runner, config.connection)?,
            values: config.values,
        })
    }
    /// Poll once, without blocking; handoff consumes the bootstrap's transport.
    /// # Errors
    /// Connection, cancellation, deadline or repeated handoff.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
    ) -> Result<Option<IedClient<StdTcpStream>>, MmsClientError<TcpError>> {
        Ok(self
            .inner
            .poll(context, context.now_ms())?
            .map(|client| IedClient::from_mms(client, self.values)))
    }
}
#[cfg(feature = "std")]
impl IedClient<StdTcpStream> {
    /// Connect and associate over explicitly unsecured TCP under one absolute deadline.
    /// # Errors
    /// Configuration, TCP, negotiation, cancellation or timeout failure.
    pub fn connect_unsecured_blocking(
        remote: SocketAddr,
        config: IedClientConfig<'_>,
        context: OperationContext<'_>,
    ) -> Result<Self, IedError<TcpError>> {
        let mut bootstrap = IedClientBootstrap::unsecured(remote, config, context)?;
        let mut client = loop {
            if let Some(client) = bootstrap.poll(context)? {
                break client;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        client.blocking().associate(context)?;
        Ok(client)
    }
}

#[cfg(feature = "std")]
struct WakeGuard<'a, W: super::asynchronous::IedWake<StdTcpStream>>(&'a mut W);
#[cfg(feature = "std")]
impl<W: super::asynchronous::IedWake<StdTcpStream>> Drop for WakeGuard<'_, W> {
    fn drop(&mut self) {
        self.0.disarm();
    }
}
#[cfg(feature = "std")]
impl IedClient<StdTcpStream> {
    /// Connect and associate without blocking an executor; runtime owns readiness/timers.
    /// TCP bootstrap uses the supplied timer and the same absolute deadline as association.
    /// # Errors
    /// Profile, socket, association, cancellation or timeout failure. Drop releases transport.
    pub async fn connect_unsecured_async<W: super::asynchronous::IedWake<StdTcpStream>>(
        remote: SocketAddr,
        config: IedClientConfig<'_>,
        context: OperationContext<'_>,
        wake: &mut W,
    ) -> Result<Self, IedError<TcpError>> {
        let mut bootstrap = IedClientBootstrap::unsecured(remote, config, context)?;
        let mut client = {
            let guard = WakeGuard(&mut *wake);
            core::future::poll_fn(|cx| {
                guard.0.arm(
                    None,
                    cx.waker(),
                    context
                        .now_ms()
                        .saturating_add(10)
                        .min(context.deadline_ms()),
                );
                match bootstrap.poll(context) {
                    Ok(Some(client)) => core::task::Poll::Ready(Ok(client)),
                    Ok(None) => core::task::Poll::Pending,
                    Err(error) => core::task::Poll::Ready(Err(error)),
                }
            })
            .await?
        };
        client.asynchronous(wake).associate(context).await?;
        Ok(client)
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::ied::asynchronous::IedWake;
    use core::{
        cell::Cell,
        future::Future,
        task::{Context, Poll, Waker},
    };
    use openiec61850_platform::{CancellationToken, SystemMonotonicClock};
    use std::net::TcpListener;

    struct Registration<'a> {
        cancellation: &'a CancellationToken,
        cancel_on_association: bool,
        armed: bool,
        association_started: &'a Cell<bool>,
        disarms: usize,
    }

    impl IedWake<StdTcpStream> for Registration<'_> {
        fn arm(&mut self, stream: Option<&StdTcpStream>, _: &Waker, _: u64) {
            if stream.is_some() && !self.association_started.get() {
                assert!(
                    !self.armed,
                    "TCP registration must be cleared before handoff"
                );
                assert_eq!(self.disarms, 1);
                self.association_started.set(true);
                if self.cancel_on_association {
                    self.cancellation.cancel();
                }
            }
            self.armed = true;
        }

        fn disarm(&mut self) {
            assert!(self.armed, "registration cleared twice");
            self.armed = false;
            self.disarms += 1;
        }
    }

    #[test]
    fn async_tcp_handoff_disarms_once_per_stage_on_cancel_or_drop() {
        for cancel_on_association in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let clock = SystemMonotonicClock::new();
            let cancellation = CancellationToken::default();
            let association_started = Cell::new(false);
            let operation = OperationContext::new(2000, &clock, &cancellation);
            let mut wake = Registration {
                cancellation: &cancellation,
                cancel_on_association,
                armed: false,
                association_started: &association_started,
                disarms: 0,
            };
            {
                let mut future = core::pin::pin!(IedClient::connect_unsecured_async(
                    listener.local_addr().unwrap(),
                    IedClientConfig::default(),
                    operation,
                    &mut wake,
                ));
                let mut cx = Context::from_waker(Waker::noop());
                loop {
                    match future.as_mut().poll(&mut cx) {
                        Poll::Ready(Err(IedError::Client(MmsClientError::Stopped(
                            openiec61850_platform::OperationStop::Cancelled,
                        )))) if cancel_on_association => {
                            break;
                        }
                        // The listening peer never answers MMS. Leaving the scope drops the future.
                        Poll::Pending if !cancel_on_association && association_started.get() => {
                            break;
                        }
                        Poll::Pending => {}
                        Poll::Ready(Err(error)) => panic!("unexpected association error: {error}"),
                        Poll::Ready(Ok(_)) => panic!("unexpected successful association"),
                    }
                    assert!(operation.checkpoint().is_ok());
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert!(association_started.get());
            assert!(!wake.armed);
            assert_eq!(wake.disarms, 2);
        }
    }
}
