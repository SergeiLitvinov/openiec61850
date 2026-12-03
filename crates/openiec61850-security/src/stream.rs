//! Mandatory TLS byte stream with bounded buffers and no plaintext fallback.
//! IEC 62351-3:2023 Ed.2; PROVISIONAL. Provider authentication is not authorization.
use crate::tls::{TlsChannelInfo, TlsPolicy, TlsProvider, TlsSession, TlsSessionConfig, TlsState};
use openiec61850_platform::{
    ByteStream, MonotonicClock, PeerMetadata, ReceiveStatus, ShutdownStatus, TransmitStatus,
};
use std::{error::Error, fmt};

/// Fatal TLS/transport error, except the explicit legacy shutdown readiness result.
/// Display/Debug redact provider/driver diagnostics; variants and Error::source retain causes.
pub enum TlsStreamError<I, T> {
    /// Underlying byte-stream failure.
    Transport(I),
    /// TLS authentication, policy, framing or deadline failure.
    Tls(T),
    /// This protected MMS adapter requires certificate authentication of the peer.
    PeerAuthenticationRequired,
    /// Invalid adapter capacity or a provider/stream violated its buffer contract.
    InvalidBounds,
    /// TCP EOF arrived without authenticated TLS close-notify.
    Truncated,
    /// Application attempted to write after TLS close started.
    WriteClosed,
    /// Use poll_shutdown_write to drain records without blocking.
    ClosePending,
    /// A previous operation failed and dropped the underlying transport.
    AlreadyFailed,
}
impl<I, T> fmt::Debug for TlsStreamError<I, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Transport(_) => "Transport([REDACTED])",
            Self::Tls(_) => "Tls([REDACTED])",
            Self::PeerAuthenticationRequired => "PeerAuthenticationRequired",
            Self::InvalidBounds => "InvalidBounds",
            Self::Truncated => "Truncated",
            Self::WriteClosed => "WriteClosed",
            Self::ClosePending => "ClosePending",
            Self::AlreadyFailed => "AlreadyFailed",
        })
    }
}
impl<I, T> fmt::Display for TlsStreamError<I, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(_) => f.write_str("TLS transport failed"),
            Self::Tls(_) => f.write_str("TLS session failed"),
            Self::InvalidBounds => f.write_str("invalid TLS stream buffer contract"),
            Self::PeerAuthenticationRequired => {
                f.write_str("TLS stream requires peer certificate authentication")
            }
            Self::Truncated => f.write_str("transport EOF without TLS close-notify"),
            Self::WriteClosed => f.write_str("TLS write side is closing"),
            Self::ClosePending => f.write_str("TLS close output is still pending"),
            Self::AlreadyFailed => f.write_str("TLS stream already failed"),
        }
    }
}
impl<I: Error + 'static, T: Error + 'static> Error for TlsStreamError<I, T> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Transport(e) => Some(e),
            Self::Tls(e) => Some(e),
            _ => None,
        }
    }
}
type StreamResult<S, T, V> =
    Result<V, TlsStreamError<<S as ByteStream>::Error, <T as TlsSession>::Error>>;

#[derive(Clone, Copy, Eq, PartialEq)]
enum WriteState {
    Open,
    Closing,
    Drained,
    Closed,
}

/// Owns a required TLS session and its transport. It never exposes or returns the raw stream.
///
/// Handshake progresses during ordinary non-blocking reads/writes. No application bytes are
/// accepted before TLS establishment. Each call performs bounded provider work and at most
/// one raw read and one raw write. The application must still impose overall deadlines and
/// cancellation when polling its protocol runner. The supplied clock uses the session epoch.
///
/// Immutable authenticated channel metadata remains attached to this stream for the entire
/// association. Authorization policies must consume this evidence, not socket addresses.
pub struct TlsRequiredStream<S, T, C> {
    audit: Option<SecurityEventHandler>,
    transport: Option<S>,
    metadata: PeerMetadata,
    session: T,
    clock: C,
    policy: TlsPolicy,
    channel: Option<TlsChannelInfo>,
    input: Vec<u8>,
    input_len: usize,
    output: Vec<u8>,
    output_start: usize,
    output_len: usize,
    plain: Vec<u8>,
    plain_start: usize,
    plain_len: usize,
    eof: bool,
    write_state: WriteState,
}
impl<S: ByteStream, T: TlsSession, C: MonotonicClock> TlsRequiredStream<S, T, C> {
    /// Start required TLS over an already connected stream, without performing socket I/O.
    /// Peer certificate authentication is mandatory. Policy buffers are capped at
    /// 16 MiB each; no opportunistic security mode exists.
    ///
    /// # Errors
    /// Invalid limits, credentials or provider policy drop the supplied stream.
    pub fn start<P: TlsProvider<Session = T, Error = T::Error>>(
        transport: S,
        provider: &mut P,
        config: TlsSessionConfig<'_>,
        clock: C,
    ) -> StreamResult<S, T, Self> {
        let policy = config.policy;
        if policy.peer_authentication != crate::tls::PeerAuthentication::Required {
            return Err(TlsStreamError::PeerAuthenticationRequired);
        }
        if !policy.is_valid() || policy.max_ciphertext_octets > 16 * 1024 * 1024 {
            return Err(TlsStreamError::InvalidBounds);
        }
        let session = provider.start(config).map_err(TlsStreamError::Tls)?;
        Ok(Self {
            audit: None,
            metadata: transport.peer_metadata(),
            transport: Some(transport),
            session,
            clock,
            policy,
            channel: None,
            input: vec![0; policy.max_ciphertext_octets],
            input_len: 0,
            output: vec![0; policy.max_ciphertext_octets],
            output_start: 0,
            output_len: 0,
            plain: vec![0; policy.max_plaintext_octets],
            plain_start: 0,
            plain_len: 0,
            eof: false,
            write_state: WriteState::Open,
        })
    }
    /// Start with a synchronous security-event sink, including startup rejections.
    /// The sink must perform bounded nonblocking work and bound retained events.
    /// Events contain no principal, certificate bytes or payload. Provider-specific
    /// errors remain typed return values; a failed required profile never downgrades.
    /// # Errors
    /// Same as start; a failed start emits DowngradeRejected before returning.
    pub fn start_audited<P: TlsProvider<Session = T, Error = T::Error>>(
        transport: S,
        provider: &mut P,
        config: TlsSessionConfig<'_>,
        clock: C,
        sink: impl Fn(crate::event::SecurityEvent<'_>) + Send + Sync + 'static,
    ) -> StreamResult<S, T, Self> {
        let now = clock.now_ms();
        match Self::start(transport, provider, config, clock) {
            Ok(mut stream) => {
                stream.audit = Some(Box::new(sink));
                Ok(stream)
            }
            Err(error) => {
                sink(tls_event(
                    now,
                    crate::event::SecurityEventCode::DowngradeRejected,
                ));
                Err(error)
            }
        }
    }
    /// Install/replace a sink for future events (does not replay earlier lifecycle events).
    pub fn set_security_event_handler(
        &mut self,
        sink: impl Fn(crate::event::SecurityEvent<'_>) + Send + Sync + 'static,
    ) {
        self.audit = Some(Box::new(sink));
    }
    fn audit(&self, code: crate::event::SecurityEventCode) {
        if let Some(sink) = &self.audit {
            sink(tls_event(self.clock.now_ms(), code));
        }
    }

    /// Authenticated immutable metadata, absent until handshake validation succeeds.
    #[must_use]
    pub const fn channel_info(&self) -> Option<&TlsChannelInfo> {
        self.channel.as_ref()
    }
    fn finish<V>(&mut self, result: StreamResult<S, T, V>) -> StreamResult<S, T, V> {
        if result.is_err() && self.transport.is_some() {
            self.audit(if self.channel.is_none() {
                crate::event::SecurityEventCode::DowngradeRejected
            } else {
                crate::event::SecurityEventCode::ProtectedStreamFailed
            });
            self.transport = None;
        }
        result
    }
    fn transport(&mut self) -> StreamResult<S, T, &mut S> {
        self.transport.as_mut().ok_or(TlsStreamError::AlreadyFailed)
    }
    fn flush(&mut self) -> StreamResult<S, T, ()> {
        if self.output_start == self.output_len {
            return Ok(());
        }
        let stream = self
            .transport
            .as_mut()
            .ok_or(TlsStreamError::AlreadyFailed)?;
        match stream
            .transmit(&self.output[self.output_start..self.output_len])
            .map_err(TlsStreamError::Transport)?
        {
            TransmitStatus::Data(n) if n > 0 && n <= self.output_len - self.output_start => {
                self.output_start += n;
            }
            TransmitStatus::WouldBlock => {}
            TransmitStatus::Data(_) => return Err(TlsStreamError::InvalidBounds),
        }
        Ok(())
    }
    fn pending_output(&self) -> usize {
        self.output_len - self.output_start
    }
    fn step(&mut self) -> StreamResult<S, T, ()> {
        self.transport()?;
        self.flush()?;
        if self.pending_output() != 0 || self.plain_start != self.plain_len {
            return Ok(());
        }
        if self.input_len == 0 && !self.eof {
            let stream = self
                .transport
                .as_mut()
                .ok_or(TlsStreamError::AlreadyFailed)?;
            match stream
                .receive(&mut self.input)
                .map_err(TlsStreamError::Transport)?
            {
                ReceiveStatus::Data(n) if n > 0 && n <= self.input.len() => self.input_len = n,
                ReceiveStatus::WouldBlock => {}
                ReceiveStatus::EndOfStream => {
                    if !self.session.peer_has_closed() {
                        return Err(TlsStreamError::Truncated);
                    }
                    self.eof = true;
                }
                ReceiveStatus::Data(_) => return Err(TlsStreamError::InvalidBounds),
            }
        }
        if self.session.state() == TlsState::Closed {
            if self.input_len != 0 || !self.session.peer_has_closed() {
                return Err(TlsStreamError::Truncated);
            }
            return Ok(());
        }
        let progress = self
            .session
            .receive(
                self.clock.now_ms(),
                &self.input[..self.input_len],
                &mut self.plain,
                &mut self.output,
            )
            .map_err(TlsStreamError::Tls)?;
        if progress.consumed > self.input_len
            || progress.plaintext_produced > self.plain.len()
            || progress.ciphertext_produced > self.output.len()
        {
            return Err(TlsStreamError::InvalidBounds);
        }
        self.input.copy_within(progress.consumed..self.input_len, 0);
        self.input_len -= progress.consumed;
        self.output_start = 0;
        self.output_len = progress.ciphertext_produced;
        self.plain_start = 0;
        self.plain_len = progress.plaintext_produced;
        if let Some(info) = self.session.channel_info() {
            if self.channel.as_ref().is_some_and(|old| old != info) {
                return Err(TlsStreamError::InvalidBounds);
            }
            if self.channel.is_none() {
                self.channel = Some(info.clone());
                self.audit(crate::event::SecurityEventCode::SessionEstablished);
            }
        }
        if self.plain_len != 0 && self.channel.is_none() {
            return Err(TlsStreamError::InvalidBounds);
        }
        Ok(())
    }
    fn receive_inner(&mut self, output: &mut [u8]) -> StreamResult<S, T, ReceiveStatus> {
        self.step()?;
        let count = output.len().min(self.plain_len - self.plain_start);
        if count != 0 {
            output[..count]
                .copy_from_slice(&self.plain[self.plain_start..self.plain_start + count]);
            self.plain_start += count;
            return Ok(ReceiveStatus::Data(count));
        }
        if self.eof && self.plain_start == self.plain_len {
            Ok(ReceiveStatus::EndOfStream)
        } else {
            Ok(ReceiveStatus::WouldBlock)
        }
    }
    fn transmit_inner(&mut self, input: &[u8]) -> StreamResult<S, T, TransmitStatus> {
        self.transport()?;
        if self.write_state != WriteState::Open {
            return Err(TlsStreamError::WriteClosed);
        }
        self.step()?;
        if self.channel.is_none() || self.pending_output() != 0 {
            return Ok(TransmitStatus::WouldBlock);
        }
        let count = input.len().min(self.policy.max_plaintext_octets);
        let progress = self
            .session
            .send(&input[..count], &mut self.output)
            .map_err(TlsStreamError::Tls)?;
        if progress.consumed > count || progress.ciphertext_produced > self.output.len() {
            return Err(TlsStreamError::InvalidBounds);
        }
        self.output_start = 0;
        self.output_len = progress.ciphertext_produced;
        if progress.consumed == 0 {
            Ok(TransmitStatus::WouldBlock)
        } else {
            Ok(TransmitStatus::Data(progress.consumed))
        }
    }
    fn shutdown_inner(&mut self) -> StreamResult<S, T, ShutdownStatus> {
        self.transport()?;
        if self.write_state == WriteState::Closed {
            return Ok(ShutdownStatus::Complete);
        }
        if self.write_state == WriteState::Open {
            self.write_state = WriteState::Closing;
        }
        self.flush()?;
        if self.pending_output() != 0 {
            return Ok(ShutdownStatus::Pending {
                pending_octets: self.pending_output(),
            });
        }
        if self.write_state == WriteState::Closing {
            let progress = self
                .session
                .close(&mut self.output)
                .map_err(TlsStreamError::Tls)?;
            if progress.ciphertext_produced > self.output.len() {
                return Err(TlsStreamError::InvalidBounds);
            }
            self.output_start = 0;
            self.output_len = progress.ciphertext_produced;
            if !progress.wants_write {
                self.write_state = WriteState::Drained;
            }
            return Ok(ShutdownStatus::Pending {
                pending_octets: self.pending_output(),
            });
        }
        let status = self
            .transport()?
            .poll_shutdown_write()
            .map_err(TlsStreamError::Transport)?;
        if status == ShutdownStatus::Complete {
            self.write_state = WriteState::Closed;
        }
        Ok(status)
    }
}
impl<S: ByteStream, T: TlsSession, C: MonotonicClock> ByteStream for TlsRequiredStream<S, T, C> {
    type Error = TlsStreamError<S::Error, T::Error>;
    fn peer_metadata(&self) -> PeerMetadata {
        self.metadata
    }
    fn receive(&mut self, output: &mut [u8]) -> Result<ReceiveStatus, Self::Error> {
        let result = self.receive_inner(output);
        self.finish(result)
    }
    fn transmit(&mut self, input: &[u8]) -> Result<TransmitStatus, Self::Error> {
        let result = self.transmit_inner(input);
        self.finish(result)
    }
    fn shutdown_write(&mut self) -> Result<(), Self::Error> {
        match self.poll_shutdown_write()? {
            ShutdownStatus::Complete => Ok(()),
            ShutdownStatus::Pending { .. } => Err(TlsStreamError::ClosePending),
        }
    }
    fn poll_shutdown_write(&mut self) -> Result<ShutdownStatus, Self::Error> {
        let result = self.shutdown_inner();
        self.finish(result)
    }
}

fn tls_event(
    now: u64,
    code: crate::event::SecurityEventCode,
) -> crate::event::SecurityEvent<'static> {
    use crate::event::{SecurityEvent, SecurityEventCode, SecurityProtocol, SecuritySeverity};
    SecurityEvent {
        monotonic_ms: now,
        utc_s: None,
        protocol: SecurityProtocol::Tls,
        severity: if code == SecurityEventCode::SessionEstablished {
            SecuritySeverity::Information
        } else {
            SecuritySeverity::Incident
        },
        code,
        identity: None,
        object_reference: None,
        association: None,
        generation: None,
    }
}

type SecurityEventHandler = Box<dyn Fn(crate::event::SecurityEvent<'_>) + Send + Sync>;

/// Session-bound journal observations for a protected MMS association.
#[cfg(feature = "journal-evidence")]
pub mod journal;
