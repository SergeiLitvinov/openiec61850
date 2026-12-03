//! Unsegmented Session user Abort requesting transport release.
//! X.225 (11/1995), 7.9 and 8.3.9 / Table 19. PROVISIONAL.
use super::{
    BorrowedSessionEvent, SessionCore, SessionPhase, SessionRunnerError, SessionRunnerState,
    encode_output,
};
use crate::stream::storage::Buffer;
use crate::{SessionDataError, SpduKind, decode_spdu};
#[cfg(all(test, feature = "alloc"))]
use {
    super::{SessionEvent, SessionRunner},
    alloc::{vec, vec::Vec},
};

pub(super) fn encode_control<B: Buffer, E>(
    buffer: &mut B,
    code: u8,
    abort: bool,
    payload: &[u8],
) -> Result<(), SessionRunnerError<E>> {
    let (parameter, parameter_len) = crate::session::unit_header(193, payload.len())
        .map_err(SessionDataError::from)
        .map_err(SessionRunnerError::Data)?;
    let parameters = usize::from(abort) * 3 + parameter_len + payload.len();
    let (spdu, spdu_len) = crate::session::unit_header(code, parameters)
        .map_err(SessionDataError::from)
        .map_err(SessionRunnerError::Data)?;
    let required = spdu_len + parameters;
    encode_output(buffer, |output| {
        if output.len() < required {
            return Err(SessionRunnerError::OutputTooSmall {
                available: output.len(),
                required,
            });
        }
        output[..spdu_len].copy_from_slice(&spdu[..spdu_len]);
        let mut offset = spdu_len;
        if abort {
            // PI 17: release transport + user abort.
            output[offset..offset + 3].copy_from_slice(&[17, 1, 3]);
            offset += 3;
        }
        output[offset..offset + parameter_len].copy_from_slice(&parameter[..parameter_len]);
        offset += parameter_len;
        output[offset..required].copy_from_slice(payload);
        Ok(required)
    })?;
    Ok(())
}
#[allow(
    private_bounds,
    reason = "storage implementations are sealed behind public owned/borrowed aliases"
)]
impl<B: Buffer> SessionRunnerState<B> {
    /// Queue the supported unsegmented user Abort with transport release.
    /// State becomes terminal only after complete queue admission.
    /// # Errors
    /// Phase, payload/SPDU/TSDU bounds, scratch or lower transmit capacity.
    pub fn queue_abort<E>(&mut self, payload: &[u8]) -> Result<(), SessionRunnerError<E>> {
        let state = &mut self.session;
        if state.phase != SessionPhase::Established {
            return Err(SessionRunnerError::UnexpectedPhase {
                actual: state.phase,
            });
        }
        state.check_control_size(payload.len())?;
        encode_control(&mut state.transmit_session, 25, true, payload)?;
        self.cotp
            .queue_tsdu(&state.transmit_session)
            .map_err(SessionRunnerError::Cotp)?;
        state.phase = SessionPhase::Aborted;
        Ok(())
    }
}
impl<B: Buffer> SessionCore<B> {
    pub(super) fn receive_abort<'a, E>(
        &mut self,
        data: &'a [u8],
    ) -> Result<Option<BorrowedSessionEvent<'a>>, SessionRunnerError<E>> {
        if self.phase != SessionPhase::Established {
            return Err(SessionRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let spdu = decode_spdu(data).map_err(SessionRunnerError::Decode)?;
        if spdu.kind != SpduKind::Other(25) || !spdu.user_information.is_empty() {
            return Err(SessionRunnerError::UnexpectedEvent);
        }
        let mut disconnect = false;
        let mut payload = None;
        for unit in spdu.parameter_units() {
            let unit = unit.map_err(SessionRunnerError::Decode)?;
            match unit.code {
                // go-mms also sets the X.225 no-reason bit on user abort with release.
                17 if !disconnect && matches!(unit.value, [0x03 | 0x0b]) => disconnect = true,
                193 if payload.is_none() => {
                    self.check_control_size(unit.value.len())?;
                    payload = Some(unit.value);
                }
                _ => return Err(SessionRunnerError::UnexpectedEvent),
            }
        }
        if !disconnect {
            return Err(SessionRunnerError::UnexpectedEvent);
        }
        let payload = payload.ok_or(SessionRunnerError::UnexpectedEvent)?;
        self.phase = SessionPhase::Aborted;
        Ok(Some(BorrowedSessionEvent::Aborted(payload)))
    }
}
#[cfg(all(test, feature = "alloc"))]
fn encode<E>(payload: &[u8]) -> Result<Vec<u8>, SessionRunnerError<E>> {
    let mut bytes = Vec::new();
    encode_control(&mut bytes, 25, true, payload)?;
    Ok(bytes)
}
#[cfg(all(test, feature = "alloc"))]
impl SessionRunner {
    fn receive_abort<E>(
        &mut self,
        data: &[u8],
    ) -> Result<Option<SessionEvent>, SessionRunnerError<E>> {
        self.session
            .receive_abort(data)
            .map(|event| event.map(BorrowedSessionEvent::into_owned))
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{SessionRunnerConfig, TpktStreamLimits};
    use core::convert::Infallible;
    fn established() -> SessionRunner {
        let mut runner = SessionRunner::responder::<Infallible>(
            1,
            TpktStreamLimits::default(),
            1024,
            SessionRunnerConfig::default(),
        )
        .unwrap();
        runner.session.phase = SessionPhase::Established;
        runner
    }
    #[test]
    fn fixed_vector_and_terminal_state() {
        let encoded = encode::<Infallible>(&[0xa0, 0]).unwrap();
        assert_eq!(encoded, [25, 7, 17, 1, 3, 193, 2, 0xa0, 0]);
        let mut runner = established();
        assert_eq!(
            runner.receive_abort::<Infallible>(&encoded).unwrap(),
            Some(SessionEvent::Aborted(vec![0xa0, 0]))
        );
        assert_eq!(runner.session.phase, SessionPhase::Aborted);
        assert!(runner.receive_abort::<Infallible>(&encoded).is_err());
        assert!(runner.queue_ssdu::<Infallible>(b"late").is_err());
        assert!(runner.queue_abort::<Infallible>(&[0xa0, 0]).is_err());
    }
    #[test]
    fn rejects_malformed_unsupported_and_oversized_abort_without_state_commit() {
        for wire in [
            &[25, 0][..],
            &[25, 5, 17, 1, 1, 193, 0],
            &[25, 5, 17, 1, 2, 193, 0],
            &[25, 5, 17, 1, 0x09, 193, 0],
            &[25, 5, 17, 1, 0x83, 193, 0],
            &[25, 8, 17, 1, 3, 17, 1, 3, 193, 0],
            &[25, 7, 17, 1, 3, 193, 0, 193, 0],
            &[25, 5, 17, 1, 3, 193, 0, 0],
            &[25, 6, 17, 1, 3, 193, 2, 0],
            &[25, 8, 17, 1, 3, 25, 1, 3, 193, 0],
        ] {
            let mut runner = established();
            assert!(runner.receive_abort::<Infallible>(wire).is_err());
            assert_eq!(runner.session.phase, SessionPhase::Established);
        }
        let mut runner = established();
        runner.session.config.maximum_ssdu_len = 1;
        assert!(
            runner
                .receive_abort::<Infallible>(&encode::<Infallible>(&[0xa0, 0]).unwrap())
                .is_err()
        );
        assert!(runner.queue_abort::<Infallible>(&[0xa0, 0]).is_err());
        assert_eq!(runner.session.phase, SessionPhase::Established);
    }
}
