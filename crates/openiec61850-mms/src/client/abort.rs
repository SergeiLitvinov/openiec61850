//! Bounded ACSE user Abort: drain output, discard late input and await transport EOF.
use super::{MmsClient, MmsClientError, MmsClientEvent, State};
use crate::connection::{MmsConnection, MmsShutdownStatus};
use alloc::boxed::Box;
use openiec61850_acse::AbortSource;
use openiec61850_osi::TpktTransmitStatus;
use openiec61850_platform::{ByteStream, OperationContext, OperationStop, ReceiveStatus};

pub(super) struct AbortClose<S> {
    connection: MmsConnection<S>,
    deadline: u64,
    write_closed: bool,
    peer_eof: bool,
}

impl<S: ByteStream> MmsClient<S> {
    /// Queues ACSE user Abort and starts bounded output/transport-close draining.
    ///
    /// Requires Ready: outstanding requests must complete first, or use disconnect
    /// to abandon them immediately with unknown delivery/outcome. No MMS Conclude
    /// or ACSE release is sent and late input is discarded without service dispatch.
    /// Success requires output/transport close-record draining and peer EOF, without
    /// an ACSE acknowledgement. This does not undo completed peer operations.
    /// The absolute monotonic deadline is fixed and cannot be renewed.
    ///
    /// # Errors
    /// Busy/state/queue failures preserve the existing client. A later poll error
    /// drops the transport; no request or Abort is retried automatically.
    pub fn abort(&mut self, deadline: u64) -> Result<(), MmsClientError<S::Error>> {
        self.active()?
            .runner_mut()
            .abort(AbortSource::User, None)
            .map_err(MmsClientError::Protocol)?;
        let State::Active(connection) = core::mem::replace(&mut self.state, State::Failed) else {
            unreachable!("validated ready association");
        };
        self.state = State::Aborting(Box::new(AbortClose {
            connection: *connection,
            deadline,
            write_closed: false,
            peer_eof: false,
        }));
        Ok(())
    }

    /// Drops every owned transport/queue immediately, without sending more bytes.
    ///
    /// Returns the abandoned invoke ID, if any. Its delivery and peer-side result
    /// are unknown: this does not cancel or roll back a remote operation. Reconcile
    /// mutations before considering a new request. Connecting, Ready, Busy, Closing
    /// and Aborting become Disconnected; existing terminal states remain unchanged.
    /// Repeated calls do no I/O and return None. Reconnect requires a fresh client
    /// and runner; neither queued services nor old file handles are transferred.
    pub fn disconnect(&mut self) -> Option<u32> {
        self.reverse_file = None;
        let abandoned = self.pending.take().map(|pending| pending.id);
        if matches!(
            self.state,
            State::Connecting(_) | State::Active(_) | State::Closing(_) | State::Aborting(_)
        ) {
            self.state = State::Disconnected;
        }
        abandoned
    }
}

impl<S: ByteStream> AbortClose<S> {
    pub(super) fn stream(&self) -> &S {
        self.connection.stream()
    }

    pub(super) fn poll(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        if now >= self.deadline {
            return Err(MmsClientError::Stopped(OperationStop::DeadlineElapsed));
        }
        let sent = self.connection.flush_transmit(context).map_err(|error| {
            error.operation_stop().map_or_else(
                || MmsClientError::Connection(error),
                MmsClientError::Stopped,
            )
        })?;
        // Never pump input after committing Abort: late MMS replies/reports must
        // not delay termination or re-enter a cleared association state.
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        if !self.write_closed {
            self.write_closed = self
                .connection
                .shutdown_write()
                .map_err(MmsClientError::Connection)?
                == MmsShutdownStatus::Shutdown;
        }
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        let mut received_data = false;
        if !self.peer_eof {
            match self.connection.discard_input(context).map_err(|error| {
                error.operation_stop().map_or_else(
                    || MmsClientError::Connection(error),
                    MmsClientError::Stopped,
                )
            })? {
                ReceiveStatus::EndOfStream => self.peer_eof = true,
                ReceiveStatus::Data(_) => received_data = true,
                ReceiveStatus::WouldBlock => {}
            }
        }
        if self.write_closed && self.peer_eof {
            return Ok(MmsClientEvent::Aborted);
        }
        if received_data {
            return Ok(MmsClientEvent::Progress);
        }
        Ok(match sent {
            TpktTransmitStatus::Progress => MmsClientEvent::Progress,
            TpktTransmitStatus::WouldBlock | TpktTransmitStatus::Idle => MmsClientEvent::WouldBlock,
        })
    }
}
