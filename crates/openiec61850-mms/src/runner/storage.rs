//! Safe partitioning of a caller byte region for the original complete MMS stack.
use super::MmsBuffers;
use openiec61850_acse::runner::AcseBuffers;
use openiec61850_osi::{CotpBuffers, SessionBuffers};
use openiec61850_presentation::runner::PresentationBuffers;

/// Explicit capacities for a uniform caller-memory stack layout.
/// This is storage engineering, not protocol negotiation: configure each engine's
/// limits to fit these regions, allowing for its enclosing headers. Invocation slots
/// and server capability storage remain independently supplied by the application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsBufferLayout {
    /// Each COTP/TPKT receive and transmit frame region.
    pub frame_bytes: usize,
    /// Each of ten retained data/connection/upper-protocol regions.
    pub pdu_bytes: usize,
    /// Each proposed-presentation-context and ACSE-application-context region.
    pub metadata_bytes: usize,
}

/// Invalid layout or insufficient caller storage, before any storage mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerMmsBufferError {
    /// Every capacity must be nonzero and the total must fit usize.
    Layout,
    /// The entire layout must fit before any region is borrowed.
    Capacity,
}
impl core::fmt::Display for CallerMmsBufferError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Layout => "invalid caller MMS buffer layout",
            Self::Capacity => "caller MMS byte region too small",
        })
    }
}
impl core::error::Error for CallerMmsBufferError {}

impl CallerMmsBufferLayout {
    /// Exact byte requirement, without alignment padding or an allocator.
    /// # Errors
    /// Zero capacities or arithmetic overflow.
    pub const fn required_bytes(self) -> Result<usize, CallerMmsBufferError> {
        if self.frame_bytes == 0 || self.pdu_bytes == 0 || self.metadata_bytes == 0 {
            return Err(CallerMmsBufferError::Layout);
        }
        let Some(frames) = self.frame_bytes.checked_mul(2) else {
            return Err(CallerMmsBufferError::Layout);
        };
        let Some(pdus) = self.pdu_bytes.checked_mul(10) else {
            return Err(CallerMmsBufferError::Layout);
        };
        let Some(metadata) = self.metadata_bytes.checked_mul(2) else {
            return Err(CallerMmsBufferError::Layout);
        };
        let Some(data) = frames.checked_add(pdus) else {
            return Err(CallerMmsBufferError::Layout);
        };
        match data.checked_add(metadata) {
            Some(total) => Ok(total),
            None => Err(CallerMmsBufferError::Layout),
        }
    }

    /// Borrow disjoint original stack buffers from one complete caller byte region.
    /// No bytes are initialized or cleared, including unused trailing bytes. Drop
    /// the original runner before borrowing the region for a new association; this
    /// does not itself retire model/service owners or preserve negotiated state.
    /// # Errors
    /// Invalid layout or short complete region. All bytes remain unchanged.
    pub fn partition(self, storage: &mut [u8]) -> Result<MmsBuffers<'_>, CallerMmsBufferError> {
        let required = self.required_bytes()?;
        if storage.len() < required {
            return Err(CallerMmsBufferError::Capacity);
        }
        let (region, _) = storage.split_at_mut(required);
        let (receive_frame, region) = region.split_at_mut(self.frame_bytes);
        let (transmit_frame, region) = region.split_at_mut(self.frame_bytes);
        let (transport_input, region) = region.split_at_mut(self.pdu_bytes);
        let (session_input, region) = region.split_at_mut(self.pdu_bytes);
        let (connection, region) = region.split_at_mut(self.pdu_bytes);
        let (transmit_session, region) = region.split_at_mut(self.pdu_bytes);
        let (proposed_contexts, region) = region.split_at_mut(self.metadata_bytes);
        let (receive_presentation, region) = region.split_at_mut(self.pdu_bytes);
        let (transmit_presentation, region) = region.split_at_mut(self.pdu_bytes);
        let (application_context, region) = region.split_at_mut(self.metadata_bytes);
        let (receive_acse, region) = region.split_at_mut(self.pdu_bytes);
        let (transmit_acse, region) = region.split_at_mut(self.pdu_bytes);
        let (receive_mms, transmit_mms) = region.split_at_mut(self.pdu_bytes);
        Ok(MmsBuffers {
            acse: AcseBuffers {
                presentation: PresentationBuffers {
                    session: SessionBuffers {
                        cotp: CotpBuffers {
                            receive_frame,
                            transmit_frame,
                            receive_tsdu: transport_input,
                        },
                        receive_ssdu: session_input,
                        connection,
                        transmit_session,
                    },
                    proposed_contexts,
                    receive_presentation,
                    transmit_presentation,
                },
                application_context,
                receive_acse,
                transmit_acse,
            },
            receive_mms,
            transmit_mms,
        })
    }
}
