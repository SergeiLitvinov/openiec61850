//! Bounded reverse Open/Read/Close and one-time publication of staged bytes.
use crate::error_pdu::{
    ConfirmedErrorPdu, ErrorClass, ErrorPduLimits, ErrorPduSliceError, ServiceError,
    confirmed_error_size, decode_cancel_request, encode_cancel_response_into,
    encode_confirmed_error_into,
};
use crate::file_service::{
    BorrowedFileName, BorrowedFileRequest as Request, BorrowedFileResponse as Reply, FileError,
    FileLimits, decode_file_request_borrowed, decode_file_response_borrowed,
    encode_file_request_into, encode_file_response_into, measure_file_request,
    measure_file_response,
};
use crate::runner::{BorrowedMmsRunner, BorrowedMmsRunnerError};
use core::convert::Infallible;
use openiec61850_ber::SliceEncodeError;

/// Admission or wire failure. Retriable queue refusal leaves the current turn intact.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerObtainFileError {
    /// Wrong phase, request name or reverse service.
    State,
    /// File request or reply codec refusal.
    File(FileError),
    /// Negative response codec refusal.
    Negative(ErrorPduSliceError),
    /// Malformed peer Cancel request.
    Cancel,
    /// Original association, invocation, budget or queue refusal.
    Runner(BorrowedMmsRunnerError<Infallible>),
}

#[derive(Clone, Copy)]
enum Phase {
    Open,
    Read(i32),
    Close { handle: i32, failed: bool },
    Ready,
    Published,
    Failed,
    Complete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stop {
    Running,
    Local,
    PeerPending,
    PeerAcknowledged,
}

/// One authorized destination transfer. The application owns the retained names, buffer,
/// association lifetime and storage policy. Use the same original runner for every call.
/// Drop the transfer on association loss before reusing the runner storage.
/// Bytes in the supplied buffer are staging until the publication callback succeeds.
pub struct CallerObtainFile<'name, 'buffer> {
    source: BorrowedFileName<'name>,
    destination: BorrowedFileName<'name>,
    buffer: &'buffer mut [u8],
    limits: FileLimits,
    maximum_chunks: usize,
    runner_storage: usize,
    original: u32,
    pending: Option<u32>,
    phase: Phase,
    size: usize,
    used: usize,
    chunks: usize,
    stop: Stop,
}

impl<'name, 'buffer> CallerObtainFile<'name, 'buffer> {
    /// Check the retained ObtainFile before reserving its invocation or workspace.
    /// A reverse Open must fit with a short invoke ID. Each actual reverse ID is
    /// checked separately when queueing. Both final outcomes must fit the original ID.
    /// # Errors
    /// Wrong state, malformed file request, incoming invocation refusal or peer PDU budget.
    pub fn preflight_begin<'packet>(
        runner: &'packet BorrowedMmsRunner<'_, '_>,
        limits: FileLimits,
    ) -> Result<(BorrowedFileName<'packet>, BorrowedFileName<'packet>), CallerObtainFileError> {
        use CallerObtainFileError as E;
        let packet = runner.received_payload().ok_or(E::State)?;
        let (
            _,
            Request::Obtain {
                source,
                destination,
            },
        ) = decode_file_request_borrowed(packet, limits).map_err(E::File)?
        else {
            return Err(E::File(FileError::UnexpectedTag));
        };
        let original = runner.preflight_deferred_request().map_err(E::Runner)?;
        let maximum = runner.framed_transmit_pdu_limit();
        let open = measure_file_request(
            0,
            Request::Open {
                name: source,
                position: 0,
            },
            limits,
        )
        .map_err(E::File)?;
        let success = measure_file_response(original, Reply::Obtained, limits).map_err(E::File)?;
        let failure = confirmed_error_size(storage_error(original), ErrorPduLimits::default())
            .map_err(E::Negative)?;
        if open.max(success).max(failure) > maximum {
            return Err(E::Runner(BorrowedMmsRunnerError::PduLimit(maximum)));
        }
        Ok((source, destination))
    }

    /// Reserve the current ObtainFile only when it matches the authorized original names.
    /// Supply application-owned name storage and a destination staging buffer.
    /// # Errors
    /// Missing or mismatched request, invalid codec or incoming invocation refusal.
    pub fn begin(
        runner: &mut BorrowedMmsRunner<'_, '_>,
        source: BorrowedFileName<'name>,
        destination: BorrowedFileName<'name>,
        buffer: &'buffer mut [u8],
        limits: FileLimits,
        maximum_chunks: usize,
    ) -> Result<Self, CallerObtainFileError> {
        use CallerObtainFileError as E;
        if Self::preflight_begin(runner, limits)? != (source, destination) {
            return Err(E::State);
        }
        let original = runner.begin_deferred_request().map_err(E::Runner)?;
        Ok(Self {
            source,
            destination,
            buffer,
            limits,
            maximum_chunks,
            runner_storage: runner.deferred_storage_identity(),
            original,
            pending: None,
            phase: Phase::Open,
            size: 0,
            used: 0,
            chunks: 0,
            stop: Stop::Running,
        })
    }

    /// Stop local publication and arrange cleanup of any opened source.
    /// Returns false if a file was already published or the operation finished.
    pub fn cancel(&mut self) -> bool {
        self.stop_before_publication(Stop::Local)
    }

    /// Apply the caller's fixed absolute deadline. Continue polling the outstanding
    /// reply and source Close after expiry, or tear down the original association.
    pub fn expire(&mut self, now: u64, deadline: u64) -> bool {
        now >= deadline && self.cancel()
    }

    /// Accept the current peer Cancel for this transfer. On output refusal, retry
    /// before polling more input. Publication is fenced even while the ACK is pending.
    /// # Errors
    /// Wrong or malformed Cancel, already published transfer, or reply admission refusal.
    pub fn accept_cancel(
        &mut self,
        runner: &mut BorrowedMmsRunner<'_, '_>,
        scratch: &mut [u8],
    ) -> Result<(), CallerObtainFileError> {
        use CallerObtainFileError as E;
        self.require_original_runner(runner)?;
        let packet = runner.received_payload().ok_or(E::State)?;
        if decode_cancel_request(packet).map_err(|_| E::Cancel)? != self.original
            || self.stop == Stop::PeerAcknowledged
            || !self.stop_before_publication(Stop::PeerPending)
        {
            return Err(E::State);
        }
        let local = scratch.len();
        let peer = runner.framed_transmit_pdu_limit();
        let length = encode_cancel_response_into(self.original, &mut scratch[..local.min(peer)])
            .map_err(|error| match error {
                SliceEncodeError::BufferTooSmall { required } if required <= local => {
                    E::Runner(BorrowedMmsRunnerError::PduLimit(peer))
                }
                error => E::Negative(error.into()),
            })?;
        runner
            .acknowledge_deferred_cancel(&scratch[..length])
            .map_err(E::Runner)?;
        self.stop = Stop::PeerAcknowledged;
        Ok(())
    }

    fn stop_before_publication(&mut self, stop: Stop) -> bool {
        if matches!(self.phase, Phase::Published | Phase::Complete) {
            return false;
        }
        if self.stop == Stop::Running || stop == Stop::PeerPending {
            self.stop = stop;
        }
        self.phase = match self.phase {
            Phase::Open if self.pending.is_none() => Phase::Failed,
            Phase::Read(handle) if self.pending.is_none() => Phase::Close {
                handle,
                failed: true,
            },
            Phase::Close { handle, .. } => Phase::Close {
                handle,
                failed: true,
            },
            Phase::Ready => Phase::Failed,
            phase => phase,
        };
        true
    }

    /// Encode and admit the next reverse request. On refusal retry with the same ID.
    /// Use a fresh outgoing ID after each admitted request.
    /// # Errors
    /// Pending reply, wrong phase, insufficient scratch or original queue refusal.
    pub fn queue_next(
        &mut self,
        runner: &mut BorrowedMmsRunner<'_, '_>,
        id: u32,
        scratch: &mut [u8],
    ) -> Result<(), CallerObtainFileError> {
        use CallerObtainFileError as E;
        self.require_original_runner(runner)?;
        if self.pending.is_some() || self.stop == Stop::PeerPending {
            return Err(E::State);
        }
        let request = match self.phase {
            Phase::Open => Request::Open {
                name: self.source,
                position: 0,
            },
            Phase::Read(handle) => Request::Read(handle),
            Phase::Close { handle, .. } => Request::Close(handle),
            _ => return Err(E::State),
        };
        runner.preflight_server_request_id(id).map_err(E::Runner)?;
        let local = scratch.len();
        let peer = runner.framed_transmit_pdu_limit();
        let length =
            encode_file_request_into(id, request, self.limits, &mut scratch[..local.min(peer)])
                .map_err(|error| match error {
                    FileError::BerSlice(SliceEncodeError::BufferTooSmall { required })
                        if required <= local && required > peer =>
                    {
                        E::Runner(BorrowedMmsRunnerError::PduLimit(peer))
                    }
                    error => E::File(error),
                })?;
        runner
            .queue_server_request(&scratch[..length])
            .map_err(E::Runner)?;
        self.pending = Some(id);
        Ok(())
    }

    /// Consume the current correlated reply. A negative or invalid read reply schedules
    /// source Close before final failure. Replies without a valid matching envelope preserve
    /// the turn.
    /// # Errors
    /// Unexpected or malformed reply, wrong phase or original invocation refusal.
    pub fn accept_reply(
        &mut self,
        runner: &mut BorrowedMmsRunner<'_, '_>,
    ) -> Result<(), CallerObtainFileError> {
        use CallerObtainFileError as E;
        self.require_original_runner(runner)?;
        let (id, packet) = runner.validate_server_response().map_err(E::Runner)?;
        if self.pending != Some(id) || self.stop == Stop::PeerPending {
            return Err(E::State);
        }
        let reply = if matches!(packet.first(), Some(0xa2 | 0xa4)) {
            None
        } else {
            decode_file_response_borrowed(packet, self.limits)
                .ok()
                .map(|(_, reply)| reply)
        };
        let phase = match (self.phase, reply) {
            (Phase::Open, Some(Reply::Open(opened))) => {
                let size = usize::try_from(opened.attributes.size).ok();
                if let Some(size) =
                    size.filter(|&size| self.stop == Stop::Running && size <= self.buffer.len())
                {
                    self.size = size;
                    Phase::Read(opened.frsm_id)
                } else {
                    Phase::Close {
                        handle: opened.frsm_id,
                        failed: true,
                    }
                }
            }
            (Phase::Read(handle), Some(Reply::Read(chunk))) => {
                let end = self.used.checked_add(chunk.data.len());
                if self.stop != Stop::Running
                    || self.chunks == self.maximum_chunks
                    || (chunk.more_follows && self.chunks + 1 == self.maximum_chunks)
                    || (chunk.more_follows && chunk.data.is_empty())
                    || end.is_none_or(|end| {
                        if chunk.more_follows {
                            end >= self.size
                        } else {
                            end != self.size
                        }
                    })
                {
                    Phase::Close {
                        handle,
                        failed: true,
                    }
                } else {
                    let end = self.used + chunk.data.len();
                    self.buffer[self.used..end].copy_from_slice(chunk.data);
                    self.used = end;
                    self.chunks += 1;
                    if chunk.more_follows {
                        Phase::Read(handle)
                    } else {
                        Phase::Close {
                            handle,
                            failed: false,
                        }
                    }
                }
            }
            (Phase::Close { failed, .. }, Some(Reply::Closed)) => {
                if failed {
                    Phase::Failed
                } else {
                    Phase::Ready
                }
            }
            (Phase::Read(handle), _) => Phase::Close {
                handle,
                failed: true,
            },
            (Phase::Open | Phase::Close { .. }, _) => Phase::Failed,
            _ => return Err(E::State),
        };
        runner.complete_server_request().map_err(E::Runner)?;
        self.phase = phase;
        self.pending = None;
        Ok(())
    }

    /// Publish once and queue the final reply. Preflight success and storage failure before
    /// calling the sink. The sink must publish atomically and return false on refusal.
    /// Retry queue refusal using the same transfer. The sink is not called again.
    /// Returns true only after admitting a successful final reply. After a peer Cancel
    /// was acknowledged and source cleanup finished, returns false without another reply.
    /// # Errors
    /// Incomplete transfer, insufficient scratch/PDU budget or original queue refusal.
    pub fn finish(
        &mut self,
        runner: &mut BorrowedMmsRunner<'_, '_>,
        scratch: &mut [u8],
        publish: impl FnOnce(BorrowedFileName<'name>, &[u8]) -> bool,
    ) -> Result<bool, CallerObtainFileError> {
        use CallerObtainFileError as E;
        self.require_original_runner(runner)?;
        if self.stop == Stop::PeerPending {
            return Err(E::State);
        }
        if self.stop == Stop::PeerAcknowledged && matches!(self.phase, Phase::Failed) {
            self.phase = Phase::Complete;
            return Ok(false);
        }
        if !matches!(self.phase, Phase::Ready | Phase::Published | Phase::Failed) {
            return Err(E::State);
        }
        runner
            .require_deferred_incoming(self.original)
            .map_err(E::Runner)?;
        let limit = runner.framed_transmit_pdu_limit().min(scratch.len());
        let scratch = &mut scratch[..limit];
        let failure = |out: &mut [u8]| {
            encode_confirmed_error_into(
                storage_error(self.original),
                ErrorPduLimits::default(),
                out,
            )
            .map_err(E::Negative)
        };
        let success = |out: &mut [u8]| {
            encode_file_response_into(self.original, Reply::Obtained, self.limits, out)
                .map_err(E::File)
        };
        let length = match self.phase {
            Phase::Ready => {
                let required =
                    confirmed_error_size(storage_error(self.original), ErrorPduLimits::default())
                        .map_err(E::Negative)?;
                if required > scratch.len() {
                    return Err(E::Negative(
                        SliceEncodeError::BufferTooSmall { required }.into(),
                    ));
                }
                let length = success(scratch)?;
                if publish(self.destination, &self.buffer[..self.used]) {
                    self.phase = Phase::Published;
                    length
                } else {
                    self.phase = Phase::Failed;
                    failure(scratch)?
                }
            }
            Phase::Published => success(scratch)?,
            Phase::Failed => failure(scratch)?,
            _ => return Err(E::State),
        };
        runner
            .complete_deferred_response(&scratch[..length])
            .map_err(E::Runner)?;
        let succeeded = matches!(self.phase, Phase::Published);
        self.phase = Phase::Complete;
        Ok(succeeded)
    }

    fn require_original_runner(
        &self,
        runner: &BorrowedMmsRunner<'_, '_>,
    ) -> Result<(), CallerObtainFileError> {
        if self.runner_storage != runner.deferred_storage_identity() {
            return Err(CallerObtainFileError::State);
        }
        Ok(())
    }
}

fn storage_error(invoke_id: u32) -> ConfirmedErrorPdu<'static> {
    ConfirmedErrorPdu {
        invoke_id,
        modifier_position: None,
        service_error: ServiceError {
            error_class: ErrorClass {
                class: 11,
                value: 0,
            },
            additional_code: None,
            additional_description: None,
            service_specific_information: None,
        },
    }
}
