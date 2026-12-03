//! Runtime-independent nonblocking TCP establishment using socket2's safe socket API.
use super::{StdTcpStream, TcpError};
use crate::{OperationContext, OperationStop};
use socket2::{Domain, Protocol, Socket, Type};
use std::{io, net::SocketAddr};

/// One nonblocking TCP connection attempt. No resolver, worker or runtime is created.
/// Poll after readiness or a caller-selected bounded delay; dropping cancels the socket.
/// The original absolute deadline cannot be extended by a later context.
#[derive(Debug)]
pub struct StdTcpConnect {
    socket: Option<Socket>,
    deadline: u64,
}
impl StdTcpConnect {
    /// Start an attempt without waiting for completion.
    /// # Errors
    /// Returns cancellation/deadline or socket setup/connect failure.
    pub fn start(remote: SocketAddr, context: OperationContext<'_>) -> Result<Self, TcpError> {
        context.checkpoint().map_err(TcpError::from_stop)?;
        let socket = Socket::new(
            Domain::for_address(remote),
            Type::STREAM,
            Some(Protocol::TCP),
        )
        .map_err(TcpError::from_io)?;
        socket.set_nonblocking(true).map_err(TcpError::from_io)?;
        if let Some(error) = socket
            .connect(&remote.into())
            .err()
            .filter(|error| !pending(error))
        {
            return Err(TcpError::from_io(error));
        }
        context.checkpoint().map_err(TcpError::from_stop)?;
        Ok(Self {
            socket: Some(socket),
            deadline: context.deadline_ms(),
        })
    }
    /// Returns None while pending, or transfers the stream exactly once.
    /// `now_ms` must share the construction context's monotonic clock domain.
    /// # Errors
    /// Any failure drops the socket; polling after failure or handoff is an error.
    pub fn poll(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<Option<StdTcpStream>, TcpError> {
        let result = self.poll_inner(context.with_deadline(self.deadline), now_ms);
        if result.is_err() {
            self.socket = None;
        }
        result
    }
    fn poll_inner(
        &mut self,
        context: OperationContext<'_>,
        now_ms: u64,
    ) -> Result<Option<StdTcpStream>, TcpError> {
        context.checkpoint().map_err(TcpError::from_stop)?;
        if now_ms >= self.deadline {
            return Err(TcpError::from_stop(OperationStop::DeadlineElapsed));
        }
        let socket = self.socket.as_ref().ok_or_else(|| {
            TcpError::from_io(io::Error::new(
                io::ErrorKind::NotConnected,
                "TCP attempt already finished",
            ))
        })?;
        if let Some(error) = socket.take_error().map_err(TcpError::from_io)? {
            return Err(TcpError::from_io(error));
        }
        match socket.peer_addr() {
            Ok(_) => {
                context.checkpoint().map_err(TcpError::from_stop)?;
                StdTcpStream::from_connected(self.socket.take().expect("live socket").into())
                    .map(Some)
            }
            Err(error) if error.kind() == io::ErrorKind::NotConnected || pending(&error) => {
                Ok(None)
            }
            Err(error) => Err(TcpError::from_io(error)),
        }
    }
}
fn pending(error: &io::Error) -> bool {
    if error.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    // EINPROGRESS is not a stable std::io::ErrorKind at the project's MSRV.
    #[cfg(target_os = "linux")]
    let in_progress = Some(115);
    #[cfg(target_os = "macos")]
    let in_progress = Some(36);
    #[cfg(target_os = "windows")]
    let in_progress = Some(10036);
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    let in_progress = None;
    in_progress.is_some() && error.raw_os_error() == in_progress
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CancellationToken, MonotonicClock, NeverCancel, SystemMonotonicClock, TcpErrorKind,
    };
    #[test]
    fn connect_handoff_and_terminal_cancellation() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let clock = SystemMonotonicClock::new();
        let ctx = OperationContext::new(2000, &clock, &NeverCancel);
        let mut attempt = StdTcpConnect::start(listener.local_addr().unwrap(), ctx).unwrap();
        let stream = loop {
            if let Some(s) = attempt.poll(ctx, clock.now_ms()).unwrap() {
                break s;
            }
            std::thread::yield_now();
        };
        assert!(attempt.poll(ctx, clock.now_ms()).is_err());
        drop(stream);
        let token = CancellationToken::default();
        let ctx = OperationContext::new(2000, &clock, &token);
        let mut attempt = StdTcpConnect::start(listener.local_addr().unwrap(), ctx).unwrap();
        token.cancel();
        assert_eq!(
            attempt.poll(ctx, clock.now_ms()).unwrap_err().kind(),
            TcpErrorKind::Cancelled
        );
        assert!(attempt.socket.is_none());
        assert!(StdTcpConnect::start(listener.local_addr().unwrap(), ctx).is_err());
    }
    #[test]
    fn original_deadline_uses_live_clock_even_with_stale_poll_time() {
        struct Clock(std::cell::Cell<u64>);
        impl MonotonicClock for Clock {
            fn now_ms(&self) -> u64 {
                self.0.get()
            }
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let clock = Clock(std::cell::Cell::new(1));
        let mut attempt = StdTcpConnect::start(
            listener.local_addr().unwrap(),
            OperationContext::new(2, &clock, &NeverCancel),
        )
        .unwrap();
        clock.0.set(2);
        assert_eq!(
            attempt
                .poll(OperationContext::new(9000, &clock, &NeverCancel), 1)
                .unwrap_err()
                .kind(),
            TcpErrorKind::TimedOut
        );
        assert!(attempt.socket.is_none());
    }
    #[test]
    fn original_deadline_cannot_be_extended() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let clock = SystemMonotonicClock::new();
        let mut attempt = StdTcpConnect::start(
            listener.local_addr().unwrap(),
            OperationContext::new(2000, &clock, &NeverCancel),
        )
        .unwrap();
        assert_eq!(
            attempt
                .poll(OperationContext::new(9000, &clock, &NeverCancel), 2000)
                .unwrap_err()
                .kind(),
            TcpErrorKind::TimedOut
        );
        assert!(attempt.socket.is_none());
    }
}
