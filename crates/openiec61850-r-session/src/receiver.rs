//! One explicit source/key epoch; replay commits only after whole consumer admission.
use crate::{
    DecodedSession, PreparedReplay, Protection, ReplayScope, ReplaySnapshot, ReplayWindow,
    SecurityProfile, SessionDatagramError, SessionError, SessionKind, SessionLimits,
    SessionVersion, SessionWireProfile, codec::decode_checked,
};
use openiec61850_platform::{DatagramPort, DatagramReceive, OperationContext, OperationStop};

/// Trusted replay checkpoint bound to one receive policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionReplaySnapshot {
    /// Admitted application kind.
    pub kind: SessionKind,
    /// Installed algorithms.
    pub security: SecurityProfile,
    /// Installed wire interpretation.
    pub wire: SessionWireProfile,
    /// Explicit protocol version.
    pub version: SessionVersion,
    /// Original source, key generation and replay window.
    pub replay: ReplaySnapshot,
}

/// Allocation-free receiver policy and replay state. Packet source admission is external.
/// Algorithms, source/generation and wire interpretations never come from received metadata.
/// Unprotected profiles provide no authentication, only parsing and local duplicate filtering.
pub struct SessionReceiver {
    revoked: bool,
    kind: SessionKind,
    window: ReplayWindow,
    security: SecurityProfile,
    wire: SessionWireProfile,
    limits: SessionLimits,
    version: SessionVersion,
}
impl SessionReceiver {
    /// Restore a trusted checkpoint before accepting packets in this epoch.
    /// The application must protect the checkpoint against tampering and rollback.
    /// Persist it atomically with any application effects that must survive restart.
    ///
    /// # Errors
    /// A nonempty receiver, foreign policy/scope, or impossible bitmap.
    pub fn restore_replay(&mut self, snapshot: SessionReplaySnapshot) -> Result<(), SessionError> {
        self.restore_replay_checked(snapshot, None)
    }

    /// Restore a checkpoint against an independently trusted replay floor.
    /// Every sequence rejected by the floor remains rejected after restore.
    /// The application supplies the floor for this exact policy and protects it
    /// against tampering and rollback independently of the checkpoint.
    ///
    /// # Errors
    /// A nonempty receiver, invalid or foreign snapshot, or a checkpoint that
    /// regresses the floor or forgets any delivered sequence still in the window.
    pub fn restore_replay_at_least(
        &mut self,
        snapshot: SessionReplaySnapshot,
        floor: SessionReplaySnapshot,
    ) -> Result<(), SessionError> {
        self.restore_replay_checked(snapshot, Some(floor))
    }

    fn restore_replay_checked(
        &mut self,
        snapshot: SessionReplaySnapshot,
        floor: Option<SessionReplaySnapshot>,
    ) -> Result<(), SessionError> {
        if self.window.highest().is_some() {
            return Err(SessionError::Replay);
        }
        let restored = self.window_from_snapshot(snapshot)?;
        if let Some(floor) = floor
            && !restored.covers(&self.window_from_snapshot(floor)?)
        {
            return Err(SessionError::Replay);
        }
        self.window = restored;
        Ok(())
    }

    fn window_from_snapshot(
        &self,
        snapshot: SessionReplaySnapshot,
    ) -> Result<ReplayWindow, SessionError> {
        if snapshot.kind != self.kind
            || snapshot.security != self.security
            || snapshot.wire != self.wire
            || snapshot.version != self.version
        {
            return Err(SessionError::Key);
        }
        ReplayWindow::from_snapshot(self.window.scope(), snapshot.replay)
    }

    /// Copy the committed replay checkpoint for this receive policy.
    pub const fn replay_snapshot(&self) -> SessionReplaySnapshot {
        SessionReplaySnapshot {
            kind: self.kind,
            security: self.security,
            wire: self.wire,
            version: self.version,
            replay: self.window.snapshot(),
        }
    }
    /// Bind a caller-admitted source/key generation and immutable receive profile.
    /// No key lookup, UDP socket, clock, packet or allocation is involved.
    /// # Errors
    /// Empty/out-of-range UDP/APDU bounds or a zero payload-count quota.
    pub fn new(
        kind: SessionKind,
        scope: ReplayScope,
        security: SecurityProfile,
        wire: SessionWireProfile,
        limits: SessionLimits,
    ) -> Result<Self, SessionError> {
        Self::with_version(kind, scope, security, wire, SessionVersion::V2, limits)
    }
    /// Bind one explicit immutable wire version and admitted key/source policy.
    /// # Errors
    /// Resource refusal or unsupported version-1 encryption, without state publication.
    pub fn with_version(
        kind: SessionKind,
        scope: ReplayScope,
        security: SecurityProfile,
        wire: SessionWireProfile,
        version: SessionVersion,
        limits: SessionLimits,
    ) -> Result<Self, SessionError> {
        version.validate_security(security)?;
        if !(31..=65507).contains(&limits.max_datagram_bytes)
            || limits.max_payloads == 0
            || !(1..=65533).contains(&limits.max_apdu_bytes)
        {
            return Err(SessionError::Limit);
        }
        Ok(Self {
            kind,
            revoked: false,
            window: ReplayWindow::new(scope),
            security,
            wire,
            limits,
            version,
        })
    }
    /// Authenticate and validate the complete datagram, then reserve its replay position.
    /// Dropping the returned guard permits retry of the same packet after consumer refusal.
    /// If the packet was copied before a refusal, its workspace region is cleared.
    /// Original datagram and replay state do not change on refusal.
    /// # Errors
    /// Foreign source/generation, provider mismatch, malformed/authentication/resource or replay.
    pub fn prepare<'receiver, 'work>(
        &'receiver mut self,
        scope: ReplayScope,
        packet: &[u8],
        protection: &(impl Protection + ?Sized),
        workspace: &'work mut [u8],
    ) -> Result<PreparedSessionReceive<'receiver, 'work>, SessionError> {
        self.check_policy(scope, protection)?;
        self.prepare_admitted(scope, packet, protection, workspace)
    }

    /// Authenticate a complete packet and offer its decoded views and candidate
    /// replay snapshot to the consumer. Commit only on acceptance and clear the
    /// used workspace after the callback returns normally.
    ///
    /// # Errors
    /// The same policy and decode errors as [Self::prepare].
    pub fn receive_admit(
        &mut self,
        scope: ReplayScope,
        packet: &[u8],
        protection: &(impl Protection + ?Sized),
        workspace: &mut [u8],
        consumer: impl FnOnce(&DecodedSession<'_>, SessionReplaySnapshot) -> bool,
    ) -> Result<bool, SessionError> {
        let prepared = self.prepare(scope, packet, protection, workspace)?;
        let accepted = prepared.admit(consumer);
        clear_decoded(&mut workspace[..packet.len()]);
        Ok(accepted)
    }

    /// Poll once on the connected port already admitted for this source scope.
    /// Returns `None` only if no datagram is available. Inspect and commit the returned
    /// guard exactly as with [Self::prepare]; a dropped guard permits a later copy of
    /// the same datagram to be admitted. The port does not retain the received packet.
    /// Supply a packet buffer at least one byte larger than the configured datagram
    /// limit when the driver treats a full buffer as possible truncation.
    ///
    /// # Errors
    /// Invalid policy or empty packet storage before I/O, driver failure, truncation,
    /// or any protocol refusal from [Self::prepare].
    pub fn poll<'receiver, 'work, P: DatagramPort>(
        &'receiver mut self,
        port: &mut P,
        scope: ReplayScope,
        protection: &(impl Protection + ?Sized),
        packet: &mut [u8],
        workspace: &'work mut [u8],
    ) -> Result<Option<PreparedSessionReceive<'receiver, 'work>>, SessionDatagramError<P::Error>>
    {
        self.check_policy(scope, protection)
            .map_err(SessionDatagramError::Session)?;
        if packet.is_empty() {
            return Err(SessionDatagramError::Session(SessionError::Capacity));
        }
        let receive = port
            .receive(packet)
            .map_err(SessionDatagramError::Transport)?;
        match receive {
            DatagramReceive::WouldBlock => Ok(None),
            DatagramReceive::Data {
                length,
                truncated: false,
            } if length <= packet.len() => self
                .prepare_admitted(scope, &packet[..length], protection, workspace)
                .map(Some)
                .map_err(SessionDatagramError::Session),
            DatagramReceive::Data { .. } => Err(SessionDatagramError::Session(SessionError::Limit)),
        }
    }

    /// Check cancellation and the absolute deadline before one receive attempt.
    /// A stop leaves the buffers, port and replay state untouched.
    /// Once the port dequeues a datagram, finish validation and return its normal
    /// result even if the context then stops. Replay still requires explicit admission.
    ///
    /// # Errors
    /// The outer error is a caller stop. The inner error is the same as [Self::poll].
    pub fn poll_with_context<'receiver, 'work, P: DatagramPort>(
        &'receiver mut self,
        port: &mut P,
        scope: ReplayScope,
        protection: &(impl Protection + ?Sized),
        packet: &mut [u8],
        workspace: &'work mut [u8],
        context: OperationContext<'_>,
    ) -> Result<
        Result<Option<PreparedSessionReceive<'receiver, 'work>>, SessionDatagramError<P::Error>>,
        OperationStop,
    > {
        context.checkpoint()?;
        Ok(self.poll(port, scope, protection, packet, workspace))
    }

    /// Poll once and run admission while the decoded views are borrowed.
    /// `None` means no packet, `Some(false)` means consumer refusal, and
    /// `Some(true)` means the replay position was committed. The used workspace
    /// prefix is cleared after the callback returns normally in either case.
    ///
    /// # Errors
    /// The same policy, transport and decode errors as [Self::poll].
    pub fn poll_admit<P: DatagramPort>(
        &mut self,
        port: &mut P,
        scope: ReplayScope,
        protection: &(impl Protection + ?Sized),
        packet: &mut [u8],
        workspace: &mut [u8],
        consumer: impl FnOnce(&DecodedSession<'_>, SessionReplaySnapshot) -> bool,
    ) -> Result<Option<bool>, SessionDatagramError<P::Error>> {
        let Some(prepared) = self.poll(port, scope, protection, packet, workspace)? else {
            return Ok(None);
        };
        let length = prepared.decoded_length;
        let accepted = prepared.admit(consumer);
        clear_decoded(&mut workspace[..length]);
        Ok(Some(accepted))
    }

    fn check_policy(
        &self,
        scope: ReplayScope,
        protection: &(impl Protection + ?Sized),
    ) -> Result<(), SessionError> {
        if self.revoked
            || scope != self.window.scope()
            || protection.key_id() != scope.key_id
            || protection.profile() != self.security
        {
            return Err(SessionError::Key);
        }
        Ok(())
    }

    fn prepare_admitted<'receiver, 'work>(
        &'receiver mut self,
        scope: ReplayScope,
        packet: &[u8],
        protection: &(impl Protection + ?Sized),
        workspace: &'work mut [u8],
    ) -> Result<PreparedSessionReceive<'receiver, 'work>, SessionError> {
        let (session, replay) = decode_checked(
            packet,
            protection,
            self.wire,
            self.version,
            self.limits,
            workspace,
            |header| {
                if header.kind != self.kind {
                    return Err(SessionError::Kind);
                }
                self.window.prepare(scope, header)
            },
        )?;
        let checkpoint = SessionReplaySnapshot {
            kind: self.kind,
            security: self.security,
            wire: self.wire,
            version: self.version,
            replay: replay.snapshot(),
        };
        Ok(PreparedSessionReceive {
            session,
            replay,
            checkpoint,
            decoded_length: packet.len(),
        })
    }
    /// Disable the current receive generation before any further port reads or authentication.
    /// Historical replay state is retained. Only a successful rekey re-enables delivery.
    /// Persist revocation in the application's key policy before recreating the receiver.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Replace the independently admitted key policy under a strictly newer local generation.
    /// Outstanding receive guards exclude mutable access to this receiver. Previous committed
    /// plaintext views remain historical; they do not gain authority in the replacement epoch.
    /// The caller must install fresh key material when reusing a key ID. A local generation
    /// alone is not wire-authenticated and cannot prevent replay under an unchanged key/ID.
    /// # Errors
    /// Foreign source or non-advancing generation, without changing policy/window state.
    pub fn rekey(
        &mut self,
        scope: ReplayScope,
        security: SecurityProfile,
    ) -> Result<(), SessionError> {
        *self = self.rekeyed(scope, security)?;
        Ok(())
    }

    pub(crate) fn rekeyed(
        &self,
        scope: ReplayScope,
        security: SecurityProfile,
    ) -> Result<Self, SessionError> {
        self.version.validate_security(security)?;
        let mut window = ReplayWindow::new(self.window.scope());
        window.advance_scope(scope)?;
        Ok(Self {
            revoked: false,
            window,
            security,
            ..*self
        })
    }
    /// Exact original local source/key generation.
    pub const fn scope(&self) -> ReplayScope {
        self.window.scope()
    }
    /// Highest committed sequence; provisional/failed consumer admission never advances it.
    pub const fn highest(&self) -> Option<u32> {
        self.window.highest()
    }
}

fn clear_decoded(workspace: &mut [u8]) {
    workspace.fill(0);
    core::hint::black_box(workspace);
}

/// Whole authenticated packet and exclusive provisional replay reservation.
/// Inspect APDUs and reserve application capacity before committing/publishing side effects.
#[must_use = "Commit only after whole consumer admission; dropping preserves replay state"]
pub struct PreparedSessionReceive<'receiver, 'work> {
    session: DecodedSession<'work>,
    replay: PreparedReplay<'receiver>,
    checkpoint: SessionReplaySnapshot,
    decoded_length: usize,
}
impl<'work> PreparedSessionReceive<'_, 'work> {
    fn admit(
        self,
        consumer: impl FnOnce(&DecodedSession<'_>, SessionReplaySnapshot) -> bool,
    ) -> bool {
        let accepted = consumer(self.session(), self.replay_snapshot());
        if accepted {
            self.commit();
        }
        accepted
    }

    /// Provisional authenticated views for bounded consumer validation; not a replay commit.
    pub fn session(&self) -> &DecodedSession<'work> {
        &self.session
    }
    /// State that would result from commit. Persist only as part of the
    /// application's successful admission transaction.
    pub const fn replay_snapshot(&self) -> SessionReplaySnapshot {
        self.checkpoint
    }
    /// Committed state observed before this packet was prepared.
    pub const fn previous_replay_snapshot(&self) -> SessionReplaySnapshot {
        SessionReplaySnapshot {
            replay: self.replay.previous_snapshot(),
            ..self.checkpoint
        }
    }
    /// Infallibly commit the checked replay position and return the original workspace views.
    pub fn commit(self) -> DecodedSession<'work> {
        self.replay.commit();
        self.session
    }
}
