//! Retained complete UDP output, explicit nonce epoch and non-replayed backpressure retry.
use crate::{
    NonceEpochSource, Payload, PayloadLengthEncoding, Protection, SessionEpochError, SessionError,
    SessionHeader, SessionLimits, SessionMessage, SessionSendError, SessionVersion,
    SessionWireProfile, codec::EncodingPlan,
};
use openiec61850_platform::{DatagramPort, DatagramTransmit, OperationContext, OperationStop};
/// One key epoch with unique prefix||sequence nonces and one original pending datagram.
/// The application must choose a fresh eight-byte prefix for every sender/key epoch,
/// including reboot/recreation, and must not share that prefix/key with another sender.
/// Entropy/persistent epoch engineering is external; no deterministic default is supplied.
pub struct SessionSender<'a> {
    header: SessionHeader,
    prefix: [u8; 8],
    next: Option<u32>,
    packet: &'a mut [u8],
    length: usize,
    revoked: bool,
    wire: SessionWireProfile,
    version: SessionVersion,
}
impl<'a> SessionSender<'a> {
    /// Borrow output storage and explicitly select first sequence, key metadata and nonce epoch.
    /// The supplied header sequence is the first sequence to prepare.
    pub fn new(header: SessionHeader, nonce_prefix: [u8; 8], packet: &'a mut [u8]) -> Self {
        Self::with_encoding(
            header,
            nonce_prefix,
            PayloadLengthEncoding::ApduPlusTwo,
            packet,
        )
    }
    /// Start a fresh epoch with an explicitly engineered length profile. The choice
    /// is retained for every packet; it cannot rewrite already pending ciphertext.
    pub fn with_encoding(
        header: SessionHeader,
        nonce_prefix: [u8; 8],
        encoding: PayloadLengthEncoding,
        packet: &'a mut [u8],
    ) -> Self {
        Self::with_profile(
            header,
            nonce_prefix,
            SessionWireProfile {
                payload_length: encoding,
                ..SessionWireProfile::DEFAULT
            },
            packet,
        )
    }
    /// Start a fresh epoch with a fixed full wire profile, including the explicit
    /// pinned-publisher HMAC declaration profile when needed. No pending packet exists.
    pub fn with_profile(
        header: SessionHeader,
        nonce_prefix: [u8; 8],
        wire: SessionWireProfile,
        packet: &'a mut [u8],
    ) -> Self {
        Self::with_version(header, nonce_prefix, wire, SessionVersion::V2, packet)
    }
    /// Construct a sender with an immutable explicit version. Security is checked before prepare.
    /// V1 has no encryption; reserved nonce construction remains a V2 operation.
    pub fn with_version(
        header: SessionHeader,
        nonce_prefix: [u8; 8],
        wire: SessionWireProfile,
        version: SessionVersion,
        packet: &'a mut [u8],
    ) -> Self {
        Self {
            header,
            prefix: nonce_prefix,
            next: Some(header.sequence),
            packet,
            length: 0,
            revoked: false,
            wire,
            version,
        }
    }
    /// Reserve a fresh durable epoch before constructing an encrypted sender. Header/key/policy
    /// checks precede the sole backend call. None is WouldBlock; no packet bytes are modified.
    /// An accepted epoch is consumed even if the returned sender is dropped unused or later
    /// preparation fails. The backend owns persistence, anti-rollback and global coordination.
    /// Receiver replay-generation admission remains separate; no sequence reset is authorized.
    /// # Errors
    /// Wrong key, non-encrypted profile or original backend failure; packet storage stays unchanged.
    pub fn with_reserved_epoch<N: NonceEpochSource>(
        header: SessionHeader,
        protection: &(impl Protection + ?Sized),
        wire: SessionWireProfile,
        packet: &'a mut [u8],
        source: &mut N,
    ) -> Result<Option<Self>, SessionEpochError<N::Error>> {
        epoch_policy(header, protection).map_err(SessionEpochError::Session)?;
        let Some(prefix) = source.reserve_epoch().map_err(SessionEpochError::Source)? else {
            return Ok(None);
        };
        Ok(Some(Self::with_profile(header, prefix, wire, packet)))
    }
    /// Try one durable epoch reservation and atomically replace this drained sender's epoch.
    /// Pending output, wrong kind/key or non-encrypted policy refuses before backend I/O.
    /// None/false (WouldBlock), source error or non-advancing prefix preserves all sender state.
    /// An unusable/reserved epoch is burned by the source even when it is not installed.
    /// Crypto/transmit retry semantics are unchanged. No receiver generation is refreshed.
    /// # Errors
    /// Existing state/policy/epoch refusal or original backend failure.
    pub fn rekey_reserved<N: NonceEpochSource>(
        &mut self,
        header: SessionHeader,
        protection: &(impl Protection + ?Sized),
        source: &mut N,
    ) -> Result<bool, SessionEpochError<N::Error>> {
        if self.length != 0 {
            return Err(SessionEpochError::Session(SessionError::Pending));
        }
        if header.kind != self.header.kind {
            return Err(SessionEpochError::Session(SessionError::Kind));
        }
        self.version
            .validate_security(protection.profile())
            .map_err(SessionEpochError::Session)?;
        epoch_policy(header, protection).map_err(SessionEpochError::Session)?;
        let Some(prefix) = source.reserve_epoch().map_err(SessionEpochError::Source)? else {
            return Ok(false);
        };
        self.rekey(header, prefix)
            .map_err(SessionEpochError::Session)?;
        Ok(true)
    }
    /// Immutable locally selected protocol version; rekey does not negotiate another version.
    pub const fn version(&self) -> SessionVersion {
        self.version
    }
    /// Original installed nonce prefix; public packet metadata, not key material or storage proof.
    pub const fn nonce_prefix(&self) -> [u8; 8] {
        self.prefix
    }
    /// Prepare one complete protected packet. Whole shape/capacity/key checks precede
    /// sequence consumption; once crypto may run the sequence is burned even on refusal.
    /// Failed crypto cannot cause nonce reuse with different content. A blocked/failed
    /// transmission retries the exact immutable original packet without re-encryption.
    /// # Errors
    /// Pending output, sequence exhaustion, complete preflight or provider refusal.
    pub fn prepare(
        &mut self,
        payloads: &[Payload<'_>],
        protection: &(impl Protection + ?Sized),
        limits: SessionLimits,
        scratch: &mut [u8],
    ) -> Result<usize, SessionError> {
        if self.length != 0 {
            return Err(SessionError::Pending);
        }
        if self.revoked {
            return Err(SessionError::Key);
        }
        let sequence = self.next.ok_or(SessionError::SequenceExhausted)?;
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.prefix);
        nonce[8..].copy_from_slice(&sequence.to_be_bytes());
        let profile = protection.profile();
        let message = SessionMessage {
            header: SessionHeader {
                sequence,
                ..self.header
            },
            payloads,
            nonce: profile.needs_nonce().then_some(&nonce),
        };
        let plan = EncodingPlan::new(
            message,
            profile,
            protection.key_id(),
            self.version,
            limits,
            scratch,
            self.packet,
        )?;
        self.next = sequence.checked_add(1);
        self.length = plan.encode(protection, self.wire)?;
        Ok(self.length)
    }
    /// Original packet, unchanged by WouldBlock or transport refusal.
    pub fn pending(&self) -> Option<&[u8]> {
        (self.length != 0).then(|| &self.packet[..self.length])
    }
    /// Next unused sequence, or None after revocation or exhaustion.
    pub const fn next_sequence(&self) -> Option<u32> {
        self.next
    }
    /// Explicitly abandon a pending packet while keeping its sequence/nonce consumed.
    pub fn discard_pending(&mut self) {
        self.length = 0;
    }
    /// Disable this sending epoch and clear any retained datagram before it
    /// can be retried. Only a successful rekey permits preparation again.
    /// Persist the authority decision before recreating the sender.
    pub fn revoke(&mut self) {
        self.packet[..self.length].fill(0);
        self.length = 0;
        self.next = None;
        self.revoked = true;
    }
    /// Explicitly start a new key/nonce epoch after draining or discarding pending output.
    /// The big-endian nonce prefix must strictly advance, including when key ID is reused.
    /// This prevents prefix recycling within this sender; persistent/global uniqueness across
    /// recreation and other senders, key admission and key storage remain application-owned.
    /// Sequence restarts only at the supplied header value. Wire profile and storage are retained.
    /// # Errors
    /// Pending output, changed application kind or non-advancing prefix; all state is preserved.
    pub fn rekey(
        &mut self,
        header: SessionHeader,
        nonce_prefix: [u8; 8],
    ) -> Result<(), SessionError> {
        if self.length != 0 {
            return Err(SessionError::Pending);
        }
        if header.kind != self.header.kind {
            return Err(SessionError::Kind);
        }
        if nonce_prefix <= self.prefix {
            return Err(SessionError::Nonce);
        }
        self.revoked = false;
        self.header = header;
        self.prefix = nonce_prefix;
        self.next = Some(header.sequence);
        Ok(())
    }
    /// Attempt at most one complete UDP admission. Driver errors preserve pending output.
    /// # Errors
    /// No pending packet or original driver failure. WouldBlock retains every byte.
    pub fn flush<P: DatagramPort>(
        &mut self,
        port: &mut P,
    ) -> Result<DatagramTransmit, SessionSendError<P::Error>> {
        if self.length == 0 {
            return Err(SessionSendError::Session(SessionError::NoPending));
        }
        let result = port
            .transmit(&self.packet[..self.length])
            .map_err(SessionSendError::Transport)?;
        if result == DatagramTransmit::Sent {
            self.length = 0;
        }
        Ok(result)
    }

    /// Check cancellation and the absolute deadline before one datagram admission attempt.
    /// A stop leaves the pending bytes and sequence unchanged and does not call the port.
    /// Once the port accepts the datagram, its result is final even if the context then stops.
    /// # Errors
    /// The outer error is a caller stop. The inner error is a session or transport refusal.
    pub fn flush_with_context<P: DatagramPort>(
        &mut self,
        port: &mut P,
        context: OperationContext<'_>,
    ) -> Result<Result<DatagramTransmit, SessionSendError<P::Error>>, OperationStop> {
        context.checkpoint()?;
        Ok(self.flush(port))
    }
}

fn epoch_policy(
    header: SessionHeader,
    protection: &(impl Protection + ?Sized),
) -> Result<(), SessionError> {
    if header.key_id != protection.key_id() {
        return Err(SessionError::Key);
    }
    if !protection.profile().needs_nonce() {
        return Err(SessionError::Unsupported);
    }
    Ok(())
}
