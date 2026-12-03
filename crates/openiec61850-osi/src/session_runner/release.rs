//! Provisional MMS Session release mapping, checked against the pinned external peer.
use super::{
    BorrowedSessionEvent, SessionCore, SessionPhase, SessionRole, SessionRunnerError,
    SessionRunnerState,
};
use crate::stream::storage::Buffer;
use crate::{SpduKind, decode_spdu};

/// Session carrier for normal ACSE release in the MMS profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionReleaseKind {
    /// FINISH (SI 9), carrying RLRQ.
    Finish,
    /// DISCONNECT (SI 10), carrying a positive RLRE.
    Disconnect,
    /// NOT-FINISHED (SI 8), carrying a negative RLRE.
    NotFinished,
}
impl SessionReleaseKind {
    const fn identifier(self) -> u8 {
        match self {
            Self::Finish => 9,
            Self::Disconnect => 10,
            Self::NotFinished => 8,
        }
    }
}

#[allow(
    private_bounds,
    reason = "storage implementations are sealed behind public owned/borrowed aliases"
)]
impl<B: Buffer> SessionRunnerState<B> {
    /// Whether the explicit provisional MMS GT/DT and release carrier is selected.
    pub const fn uses_mms_session_profile(&self) -> bool {
        self.session.config.give_tokens_prefix
    }
    /// Queue a release carrier; lifecycle commits only after complete transport admission.
    /// # Errors
    /// Profile, phase, order, payload/SPDU/TSDU bounds or scratch/queue capacity.
    pub fn queue_release<E>(
        &mut self,
        kind: SessionReleaseKind,
        payload: &[u8],
    ) -> Result<(), SessionRunnerError<E>> {
        let state = &mut self.session;
        state.validate_release(kind, true)?;
        state.check_control_size(payload.len())?;
        super::abort::encode_control(
            &mut state.transmit_session,
            kind.identifier(),
            false,
            payload,
        )?;
        self.cotp
            .queue_tsdu(&state.transmit_session)
            .map_err(SessionRunnerError::Cotp)?;
        state.commit_release(kind);
        Ok(())
    }
}
impl<B: Buffer> SessionCore<B> {
    fn validate_release<E>(
        &self,
        kind: SessionReleaseKind,
        sending: bool,
    ) -> Result<(), SessionRunnerError<E>> {
        use SessionReleaseKind::{Disconnect, Finish, NotFinished};
        let valid = matches!(
            (self.role(), sending, self.release, kind),
            (SessionRole::Initiator, true, None, Finish)
                | (SessionRole::Responder, false, None, Finish)
                | (
                    SessionRole::Responder,
                    true,
                    Some(Finish),
                    Disconnect | NotFinished
                )
                | (
                    SessionRole::Initiator,
                    false,
                    Some(Finish),
                    Disconnect | NotFinished
                )
        );
        if !self.config.give_tokens_prefix || self.phase != SessionPhase::Established || !valid {
            return Err(SessionRunnerError::UnexpectedEvent);
        }
        Ok(())
    }

    fn commit_release(&mut self, kind: SessionReleaseKind) {
        self.release = if kind == SessionReleaseKind::NotFinished {
            None
        } else {
            Some(kind)
        };
    }

    pub(super) fn receive_release<'a, E>(
        &mut self,
        data: &'a [u8],
    ) -> Result<Option<BorrowedSessionEvent<'a>>, SessionRunnerError<E>> {
        let spdu = decode_spdu(data).map_err(SessionRunnerError::Decode)?;
        let kind = match spdu.kind {
            SpduKind::Other(9) => SessionReleaseKind::Finish,
            SpduKind::Other(10) => SessionReleaseKind::Disconnect,
            SpduKind::Other(8) => SessionReleaseKind::NotFinished,
            _ => return Err(SessionRunnerError::UnexpectedEvent),
        };
        self.validate_release(kind, false)?;
        if !spdu.user_information.is_empty() {
            return Err(SessionRunnerError::UnexpectedEvent);
        }
        let mut payload = None;
        for unit in spdu.parameter_units() {
            let unit = unit.map_err(SessionRunnerError::Decode)?;
            if unit.code != 193 || payload.is_some() {
                return Err(SessionRunnerError::UnexpectedEvent);
            }
            self.check_control_size(unit.value.len())?;
            payload = Some(unit.value);
        }
        let data = payload.ok_or(SessionRunnerError::UnexpectedEvent)?;
        self.commit_release(kind);
        Ok(Some(BorrowedSessionEvent::Release { kind, data }))
    }
}
