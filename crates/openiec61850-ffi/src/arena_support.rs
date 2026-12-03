//! Shared arena protocol-buffer partitions and caller byte-driver adapter.
use crate::OpenIec61850ArenaClientIo;
use openiec61850_acse::runner::AcseBuffers;
use openiec61850_mms::runner::MmsBuffers;
use openiec61850_osi::{CotpBuffers, SessionBuffers};
use openiec61850_platform::{
    ByteStream, MonotonicClock, PeerMetadata, ReceiveStatus, TransmitStatus,
};
use openiec61850_presentation::runner::PresentationBuffers;
pub(crate) fn protocol_buffers(bytes: &'static mut [u8], width: usize) -> MmsBuffers<'static> {
    let mut regions = bytes.chunks_exact_mut(width);
    let mut next = || regions.next().expect("checked arena region count");
    MmsBuffers {
        acse: AcseBuffers {
            presentation: PresentationBuffers {
                session: SessionBuffers {
                    cotp: CotpBuffers {
                        receive_frame: next(),
                        transmit_frame: next(),
                        receive_tsdu: next(),
                    },
                    receive_ssdu: next(),
                    connection: next(),
                    transmit_session: next(),
                },
                proposed_contexts: next(),
                receive_presentation: next(),
                transmit_presentation: next(),
            },
            application_context: next(),
            receive_acse: next(),
            transmit_acse: next(),
        },
        receive_mms: next(),
        transmit_mms: next(),
    }
}
#[derive(Debug)]
pub(crate) struct BackendError;
impl core::fmt::Display for BackendError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("arena backend contract/failure")
    }
}
impl core::error::Error for BackendError {}
pub(crate) struct Stream(pub(crate) OpenIec61850ArenaClientIo, pub(crate) bool);
impl ByteStream for Stream {
    type Error = BackendError;
    fn peer_metadata(&self) -> PeerMetadata {
        PeerMetadata {
            local_address: None,
            remote_address: None,
        }
    }
    fn receive(&mut self, out: &mut [u8]) -> Result<ReceiveStatus, BackendError> {
        if self.1 {
            return Ok(ReceiveStatus::WouldBlock);
        }
        let callback = self.0.receive.ok_or(BackendError)?;
        let n = unsafe { callback(self.0.context, out.as_mut_ptr(), out.len()) };
        match n {
            -1 => Ok(ReceiveStatus::WouldBlock),
            0 => Ok(ReceiveStatus::EndOfStream),
            n if n > 0 && usize::try_from(n).is_ok_and(|n| n <= out.len()) => {
                Ok(ReceiveStatus::Data(n.unsigned_abs()))
            }
            _ => Err(BackendError),
        }
    }
    fn transmit(&mut self, bytes: &[u8]) -> Result<TransmitStatus, BackendError> {
        let callback = self.0.transmit.ok_or(BackendError)?;
        let n = unsafe { callback(self.0.context, bytes.as_ptr(), bytes.len()) };
        match n {
            -1 | 0 => Ok(TransmitStatus::WouldBlock),
            n if n > 0 && usize::try_from(n).is_ok_and(|n| n <= bytes.len()) => {
                Ok(TransmitStatus::Data(n.unsigned_abs()))
            }
            _ => Err(BackendError),
        }
    }
    fn shutdown_write(&mut self) -> Result<(), BackendError> {
        Err(BackendError)
    }
}
pub(crate) struct Clock(pub(crate) u64);
impl MonotonicClock for Clock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}
