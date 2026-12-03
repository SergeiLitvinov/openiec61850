//! Established normal-mode user Abort carrier.
use super::{
    PresentationEvent, PresentationPhase, PresentationRunner, PresentationRunnerError,
    owned_payload,
};
use crate::{PresentationData, UserAbort, decode_user_abort_with_limits, encode_user_abort};
use alloc::vec::Vec;

impl PresentationRunner {
    /// Queues ARU-PPDU in a Session user Abort requesting transport release.
    ///
    /// # Errors
    /// Returns phase, ARU encoding or lower bound/queue failures without committing
    /// the local terminal phase. Context renegotiation and provider Abort are unsupported.
    pub fn queue_abort<E>(
        &mut self,
        data: PresentationData<'_>,
    ) -> Result<(), PresentationRunnerError<E>> {
        if self.phase != PresentationPhase::Established {
            return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let mut encoded = Vec::new();
        encode_user_abort(
            UserAbort {
                contexts: &[],
                user_data: Some(data),
            },
            &mut encoded,
        )
        .map_err(PresentationRunnerError::Presentation)?;
        // Apply the same PPDU bounds on transmit as on receive before lower admission.
        decode_user_abort_with_limits(&encoded, self.limits)
            .map_err(PresentationRunnerError::Presentation)?;
        self.session
            .queue_abort(&encoded)
            .map_err(PresentationRunnerError::Session)?;
        self.phase = PresentationPhase::Aborted;
        Ok(())
    }
    pub(super) fn receive_abort<E>(
        &mut self,
        data: &[u8],
    ) -> Result<Option<PresentationEvent>, PresentationRunnerError<E>> {
        if self.phase != PresentationPhase::Established {
            return Err(PresentationRunnerError::UnexpectedPhase { actual: self.phase });
        }
        let payload = crate::runner::decode_abort_payload(data, self.limits)
            .map_err(PresentationRunnerError::Presentation)?
            .ok_or(PresentationRunnerError::UnexpectedEvent)?;
        let payload = owned_payload(payload);
        self.phase = PresentationPhase::Aborted;
        Ok(Some(PresentationEvent::Aborted(payload)))
    }
}
