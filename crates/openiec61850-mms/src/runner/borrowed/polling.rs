//! One shared caller-buffer transport turn; no executor, allocator or implicit lifecycle.
use super::{BorrowedMmsEvent, BorrowedMmsRunner};
use crate::runner::TypedMmsClientError;
use openiec61850_osi::{TpktReceiveStatus, TpktStreamError, TpktTransmitStatus};
use openiec61850_platform::{ByteStream, OperationContext};
/// At most one transmit and one receive attempt through the existing bounded framing engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsIoProgress {
    /// Result of the transmit pump; Idle makes no backend transmit call.
    pub transmit: TpktTransmitStatus,
    /// Receive status, or none when a saved server reply prevents reading another request.
    pub receive: Option<TpktReceiveStatus>,
    /// A prepared server reply needs explicit retry/discard before upper input advances.
    pub saved_reply: bool,
}
/// One transport turn and at most one borrowed MMS event; application admission remains explicit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsPollTurn<'a> {
    /// Observable transport readiness/progress, including peer EOF.
    pub io: CallerMmsIoProgress,
    /// Existing complete upper event borrowing the caller receive storage.
    pub event: Option<BorrowedMmsEvent<'a>>,
}
/// Transport/checkpoint failure or existing protocol/typed-client failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerMmsPollError<E> {
    /// Bounded framing, stop, stream contract or backend error.
    Stream(TpktStreamError<E>),
    /// Existing upper validation/lifecycle/correlation failure.
    Protocol(TypedMmsClientError<E>),
}
impl<E: core::fmt::Display> core::fmt::Display for CallerMmsPollError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Stream(error) => error.fmt(f),
            Self::Protocol(error) => error.fmt(f),
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CallerMmsPollError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Stream(error) => Some(error),
            Self::Protocol(error) => Some(error),
        }
    }
}
impl BorrowedMmsRunner<'_, '_> {
    /// Drain at most one original framed transmit chunk without receiving or processing input.
    /// Does not retry saved upper replies or discard/expire any queued operation. After a full
    /// local drain, driver/kernel/peer work can still remain; no remote acknowledgement is inferred.
    /// # Errors
    /// Original framing/backend/contract, cancellation or deadline checkpoint failure.
    pub fn drain_transmit<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<TpktTransmitStatus, CallerMmsPollError<S::Error>> {
        self.acse_mut()
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut()
            .pump_transmit(stream, context)
            .map_err(CallerMmsPollError::Stream)
    }
    /// Pump at most one partial transmit and one partial receive on an injected byte stream.
    /// Uses the original caller-buffer TPKT/COTP/Session/Presentation/ACSE composition. No sleep,
    /// task, allocation, request admission, retry, expiry, reconnect or shutdown is installed.
    /// Saved server replies block receive until explicit retry/discard; transmission can drain.
    /// The I/O context does not replace any queued operation's deadline. Partial lower progress
    /// may precede a stop/error; upper operation ownership remains for explicit cleanup.
    /// # Errors
    /// Existing framing/backend/contract failure or deadline/cancellation checkpoint failure.
    pub fn pump_io<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsIoProgress, CallerMmsPollError<S::Error>> {
        let saved_reply = self.prepared_reply.is_some();
        let framing = self
            .acse
            .presentation_mut()
            .session_mut()
            .cotp_mut()
            .framing_mut();
        let transmit = framing
            .pump_transmit(stream, context)
            .map_err(CallerMmsPollError::Stream)?;
        let receive = if saved_reply {
            None
        } else {
            Some(
                framing
                    .pump_receive(stream, context)
                    .map_err(CallerMmsPollError::Stream)?,
            )
        };
        Ok(CallerMmsIoProgress {
            transmit,
            receive,
            saved_reply,
        })
    }
    /// Pump bounded injected I/O and process at most one existing upper event using the same clock.
    /// Inspect/validate/admit DATA before the next poll, as with process_next. EOF is an observable
    /// transport status, not an invented successful release. Stop/EOF cleanup remains explicit.
    /// # Errors
    /// pump_io failure or existing upper protocol/lifecycle failure.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        let io = self.pump_io(stream, context)?;
        let event = if io.saved_reply {
            None
        } else {
            self.process_next(context.now_ms())
                .map_err(|error| CallerMmsPollError::Protocol(error.into()))?
        };
        Ok(CallerMmsPollTurn { io, event })
    }
}
