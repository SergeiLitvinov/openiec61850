//! X.225 DATA TRANSFER segmentation and bounded SSDU reassembly.
//!
//! Standard baseline: ITU-T X.225 (11/1995), Amendments 1-2 (1997), and Technical
//! Corrigendum 1 (03/2000), clauses 7.11, 8.3.13, and 8.4.2.
//! Verification: `OPEN-NORMATIVE`.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::stream::{BorrowedBuffer, storage::Buffer};
use crate::{
    SessionDecodeError, SessionEncodeError, SessionSliceEncodeError, Spdu, SpduKind,
    encode_spdu_into,
};

#[cfg(feature = "alloc")]
use crate::encode_spdu;

const ENCLOSURE_ITEM: u8 = 25;
const BEGINNING_OF_SSDU: u8 = 0x01;
const END_OF_SSDU: u8 = 0x02;
const ENCLOSURE_MASK: u8 = BEGINNING_OF_SSDU | END_OF_SSDU;

/// Beginning/end markers carried by the X.225 Enclosure Item parameter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Enclosure {
    /// This SPDU begins an SSDU.
    pub beginning: bool,
    /// This SPDU ends an SSDU.
    pub end: bool,
}

impl Enclosure {
    /// Marker for a complete SSDU carried in one SPDU.
    pub const COMPLETE: Self = Self {
        beginning: true,
        end: true,
    };

    const fn flags(self) -> u8 {
        (if self.beginning { BEGINNING_OF_SSDU } else { 0 })
            | (if self.end { END_OF_SSDU } else { 0 })
    }
}

/// Borrowed semantic DATA TRANSFER SPDU.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SessionDataSpdu<'a> {
    /// Explicit segmentation marker. Absence means a complete unsegmented SSDU.
    pub enclosure: Option<Enclosure>,
    /// Transparent session-user data.
    pub user_information: &'a [u8],
}

impl core::fmt::Debug for SessionDataSpdu<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SessionDataSpdu")
            .field("enclosure", &self.enclosure)
            .field("user_information_len", &self.user_information.len())
            .finish_non_exhaustive()
    }
}

/// DATA TRANSFER codec, segmentation, or reassembly error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionDataError {
    /// Caller SSDU storage is below its configured bound.
    StorageTooSmall {
        /// Available octets.
        available: usize,
        /// Required octets.
        required: usize,
    },
    /// SPDU or PI framing failed to decode.
    Decode(SessionDecodeError),
    /// SPDU or PI framing failed to encode.
    Encode(SessionEncodeError),
    /// A non-DATA TRANSFER SPDU was supplied.
    UnexpectedSpduKind(SpduKind),
    /// A DATA TRANSFER parameter other than Enclosure Item was present.
    UnexpectedParameter(u8),
    /// Enclosure Item occurred more than once.
    DuplicateEnclosure,
    /// Enclosure Item did not contain exactly one octet.
    InvalidEnclosureLength(usize),
    /// Reserved Enclosure Item bits were non-zero.
    ReservedEnclosureBits(u8),
    /// Non-empty data cannot be segmented with a zero payload limit.
    ZeroSegmentPayload,
    /// The segment order is not valid for the current reassembly state.
    UnexpectedSegment(Enclosure),
    /// A non-final segment had no user information.
    EmptyNonFinalSegment,
    /// The assembled SSDU would exceed its configured bound.
    SsduTooLarge {
        /// Configured maximum.
        maximum: usize,
        /// Size after accepting the segment.
        actual: usize,
    },
}

impl fmt::Display for SessionDataError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StorageTooSmall {
                available,
                required,
            } => write!(
                formatter,
                "SSDU storage {available} is smaller than {required}"
            ),
            Self::Decode(error) => write!(formatter, "session data decoding error: {error}"),
            Self::Encode(error) => write!(formatter, "session data encoding error: {error}"),
            Self::UnexpectedSpduKind(kind) => {
                write!(formatter, "expected DATA TRANSFER SPDU, got {kind:?}")
            }
            Self::UnexpectedParameter(code) => {
                write!(formatter, "unexpected DATA TRANSFER parameter {code}")
            }
            Self::DuplicateEnclosure => formatter.write_str("duplicate Enclosure Item parameter"),
            Self::InvalidEnclosureLength(length) => {
                write!(formatter, "Enclosure Item length is {length}, expected 1")
            }
            Self::ReservedEnclosureBits(bits) => {
                write!(formatter, "reserved Enclosure Item bits set: 0x{bits:02x}")
            }
            Self::ZeroSegmentPayload => {
                formatter.write_str("non-empty SSDU cannot use a zero segment payload limit")
            }
            Self::UnexpectedSegment(enclosure) => {
                write!(formatter, "unexpected SSDU segment marker {enclosure:?}")
            }
            Self::EmptyNonFinalSegment => {
                formatter.write_str("non-final SSDU segment has no user information")
            }
            Self::SsduTooLarge { maximum, actual } => write!(
                formatter,
                "reassembled SSDU size {actual} exceeds configured maximum {maximum}"
            ),
        }
    }
}

impl Error for SessionDataError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            Self::Encode(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SessionDecodeError> for SessionDataError {
    fn from(error: SessionDecodeError) -> Self {
        Self::Decode(error)
    }
}

impl From<SessionEncodeError> for SessionDataError {
    fn from(error: SessionEncodeError) -> Self {
        Self::Encode(error)
    }
}

/// Decodes strict DATA TRANSFER parameter semantics.
///
/// # Errors
///
/// Returns [`SessionDataError`] for the wrong SPDU kind, malformed or duplicate Enclosure Items,
/// reserved marker bits, or parameters not defined for DATA TRANSFER.
pub fn decode_session_data<'a>(spdu: &Spdu<'a>) -> Result<SessionDataSpdu<'a>, SessionDataError> {
    if spdu.kind != SpduKind::DataTransfer {
        return Err(SessionDataError::UnexpectedSpduKind(spdu.kind));
    }
    let mut enclosure = None;
    for unit in spdu.parameter_units() {
        let unit = unit?;
        if unit.code != ENCLOSURE_ITEM {
            return Err(SessionDataError::UnexpectedParameter(unit.code));
        }
        if enclosure.is_some() {
            return Err(SessionDataError::DuplicateEnclosure);
        }
        let [flags] = unit.value else {
            return Err(SessionDataError::InvalidEnclosureLength(unit.value.len()));
        };
        if flags & !ENCLOSURE_MASK != 0 {
            return Err(SessionDataError::ReservedEnclosureBits(*flags));
        }
        enclosure = Some(Enclosure {
            beginning: flags & BEGINNING_OF_SSDU != 0,
            end: flags & END_OF_SSDU != 0,
        });
    }
    Ok(SessionDataSpdu {
        enclosure,
        user_information: spdu.user_information,
    })
}

/// Encode one DATA TRANSFER SPDU into caller storage.
/// # Errors
/// Exact complete output capacity or length overflow; all output remains unchanged.
pub fn encode_session_data_into(
    enclosure: Option<Enclosure>,
    user_information: &[u8],
    output: &mut [u8],
) -> Result<usize, SessionSliceEncodeError> {
    let parameter = [ENCLOSURE_ITEM, 1, enclosure.map_or(0, Enclosure::flags)];
    let parameters = if enclosure.is_some() {
        &parameter[..]
    } else {
        &[]
    };
    encode_spdu_into(SpduKind::DataTransfer, parameters, user_information, output)
}
/// Borrowed, allocation-free plan for explicitly enclosed SSDU segments.
#[derive(Clone)]
pub struct SegmentedSsdu<'a> {
    remaining: &'a [u8],
    maximum: usize,
    first: bool,
    done: bool,
}
impl fmt::Debug for SegmentedSsdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SegmentedSsdu")
            .field("remaining_octets", &self.remaining.len())
            .field("maximum", &self.maximum)
            .field("first", &self.first)
            .field("done", &self.done)
            .finish()
    }
}
impl<'a> SegmentedSsdu<'a> {
    /// Plan segments without copying or encoding payload bytes.
    /// # Errors
    /// Non-empty input with a zero user-information limit.
    pub fn new(
        ssdu: &'a [u8],
        maximum_user_information_len: usize,
    ) -> Result<Self, SessionDataError> {
        if maximum_user_information_len == 0 && !ssdu.is_empty() {
            return Err(SessionDataError::ZeroSegmentPayload);
        }
        Ok(Self {
            remaining: ssdu,
            maximum: maximum_user_information_len,
            first: true,
            done: false,
        })
    }
}
impl<'a> Iterator for SegmentedSsdu<'a> {
    type Item = SessionDataSpdu<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let length = self.remaining.len().min(self.maximum);
        let end = length == self.remaining.len();
        let segment = SessionDataSpdu {
            enclosure: Some(Enclosure {
                beginning: self.first,
                end,
            }),
            user_information: &self.remaining[..length],
        };
        self.remaining = &self.remaining[length..];
        self.first = false;
        self.done = end;
        Some(segment)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let count = if self.done {
            0
        } else {
            self.remaining.len().div_ceil(self.maximum.max(1)).max(1)
        };
        (count, Some(count))
    }
}
impl ExactSizeIterator for SegmentedSsdu<'_> {}
impl core::iter::FusedIterator for SegmentedSsdu<'_> {}

/// Appends one DATA TRANSFER SPDU.
///
/// # Errors
///
/// Returns [`SessionDataError`] if the parameter field cannot be represented.
#[cfg(feature = "alloc")]
pub fn encode_session_data(
    enclosure: Option<Enclosure>,
    user_information: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), SessionDataError> {
    let parameter = [ENCLOSURE_ITEM, 1, enclosure.map_or(0, Enclosure::flags)];
    let parameters = if enclosure.is_some() {
        &parameter[..]
    } else {
        &[]
    };
    encode_spdu(SpduKind::DataTransfer, parameters, user_information, output)?;
    Ok(())
}

/// Encodes an SSDU as one or more explicitly enclosed DATA TRANSFER SPDUs.
///
/// `max_user_information_len` bounds only the user-information part of each SPDU; the caller must
/// account for the five-octet DATA TRANSFER header when mapping this to a maximum TSDU size.
/// Output is updated atomically.
///
/// # Errors
///
/// Returns [`SessionDataError::ZeroSegmentPayload`] for non-empty input with a zero payload limit,
/// or an underlying SPDU encoding error.
#[cfg(feature = "alloc")]
pub fn encode_segmented_ssdu(
    ssdu: &[u8],
    max_user_information_len: usize,
    output: &mut Vec<Vec<u8>>,
) -> Result<(), SessionDataError> {
    let mut encoded = Vec::new();
    for segment in SegmentedSsdu::new(ssdu, max_user_information_len)? {
        let mut output = Vec::new();
        encode_session_data(segment.enclosure, segment.user_information, &mut output)?;
        encoded.push(output);
    }
    output.extend(encoded);
    Ok(())
}

/// Existing owned SSDU reassembler.
#[cfg(feature = "alloc")]
pub type SessionReassembler = SessionReassemblerState<Vec<u8>>;
/// SSDU reassembly in caller-owned storage without an allocator.
/// ```
/// use openiec61850_osi::{BorrowedSessionReassembler, SegmentedSsdu};
/// let input = [1, 2, 3, 4, 5];
/// let mut storage = [0; 8];
/// let mut state = BorrowedSessionReassembler::new(8, &mut storage).unwrap();
/// for segment in SegmentedSsdu::new(&input, 2).unwrap() {
///     if let Some(data) = state.accept(segment).unwrap() { assert_eq!(data, &input); }
/// }
/// assert!(!state.is_receiving());
/// let storage = state.into_buffer();
/// let next = BorrowedSessionReassembler::new(8, storage).unwrap();
/// assert!(!next.is_receiving());
/// ```
pub type BorrowedSessionReassembler<'a> = SessionReassemblerState<BorrowedBuffer<'a>>;
/// Shared order/size validation and reassembly for supported storage profiles.
#[derive(Clone, Debug)]
pub struct SessionReassemblerState<B> {
    buffer: B,
    maximum_ssdu_len: usize,
    completed: bool,
}
#[cfg(feature = "alloc")]
impl SessionReassemblerState<Vec<u8>> {
    /// Create an idle reassembler with an explicit SSDU bound.
    pub const fn new(maximum_ssdu_len: usize) -> Self {
        Self {
            buffer: Vec::new(),
            maximum_ssdu_len,
            completed: false,
        }
    }
    pub(crate) fn take_completed(&mut self) -> Vec<u8> {
        self.completed = false;
        core::mem::take(&mut self.buffer)
    }
    /// Accept a segment, returning a complete owned SSDU; state is preserved on error.
    /// # Errors
    /// Invalid order, empty non-final input or size limit.
    pub fn accept(
        &mut self,
        segment: SessionDataSpdu<'_>,
    ) -> Result<Option<Vec<u8>>, SessionDataError> {
        if self.accept_step(segment)? {
            self.completed = false;
            Ok(Some(core::mem::take(&mut self.buffer)))
        } else {
            Ok(None)
        }
    }
}
impl<'a> SessionReassemblerState<BorrowedBuffer<'a>> {
    /// Adopt caller storage, starting empty without clearing bytes.
    /// # Errors
    /// Storage smaller than the configured SSDU bound.
    pub fn new(maximum_ssdu_len: usize, buffer: &'a mut [u8]) -> Result<Self, SessionDataError> {
        if buffer.len() < maximum_ssdu_len {
            return Err(SessionDataError::StorageTooSmall {
                available: buffer.len(),
                required: maximum_ssdu_len,
            });
        }
        Ok(Self {
            buffer: BorrowedBuffer::new(buffer),
            maximum_ssdu_len,
            completed: false,
        })
    }
    /// Accept one segment; complete output borrows caller storage until the next mutable call.
    /// # Errors
    /// Invalid order, empty non-final input or size limit; state/output are preserved on error.
    pub fn accept(
        &mut self,
        segment: SessionDataSpdu<'_>,
    ) -> Result<Option<&[u8]>, SessionDataError> {
        if self.accept_step(segment)? {
            Ok(Some(&self.buffer))
        } else {
            Ok(None)
        }
    }
    /// Release original storage, including bytes outside the active logical SSDU.
    pub fn into_buffer(self) -> &'a mut [u8] {
        self.buffer.into_inner()
    }
}
#[allow(
    private_bounds,
    reason = "supported aliases expose private owned/borrowed storage policies"
)]
impl<B: Buffer> SessionReassemblerState<B> {
    pub(crate) fn accept_borrowed(
        &mut self,
        segment: SessionDataSpdu<'_>,
    ) -> Result<Option<&[u8]>, SessionDataError> {
        if self.accept_step(segment)? {
            Ok(Some(&self.buffer))
        } else {
            Ok(None)
        }
    }

    /// Whether an incomplete segmented SSDU is retained.
    pub fn is_receiving(&self) -> bool {
        !self.completed && !self.buffer.is_empty()
    }
    /// Discard retained SSDU state without zeroizing the underlying storage.
    pub fn reset(&mut self) {
        self.buffer.clear();
        self.completed = false;
    }
    fn accept_step(&mut self, segment: SessionDataSpdu<'_>) -> Result<bool, SessionDataError> {
        let enclosure = segment.enclosure.unwrap_or(Enclosure::COMPLETE);
        let receiving = self.is_receiving();
        if receiving == enclosure.beginning {
            return Err(SessionDataError::UnexpectedSegment(enclosure));
        }
        if !enclosure.end && segment.user_information.is_empty() {
            return Err(SessionDataError::EmptyNonFinalSegment);
        }
        let retained = if receiving { self.buffer.len() } else { 0 };
        let actual = retained.checked_add(segment.user_information.len()).ok_or(
            SessionDataError::SsduTooLarge {
                maximum: self.maximum_ssdu_len,
                actual: usize::MAX,
            },
        )?;
        if actual > self.maximum_ssdu_len {
            return Err(SessionDataError::SsduTooLarge {
                maximum: self.maximum_ssdu_len,
                actual,
            });
        }
        // Every check precedes clearing a completed SSDU or appending a new segment.
        if self.completed {
            self.buffer.clear();
        }
        self.buffer.extend_from_slice(segment.user_information);
        self.completed = enclosure.end;
        Ok(enclosure.end)
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::decode_spdu;

    fn decode(input: &[u8]) -> SessionDataSpdu<'_> {
        let spdu = decode_spdu(input).expect("SPDU framing");
        decode_session_data(&spdu).expect("DATA TRANSFER semantics")
    }

    #[test]
    fn round_trips_enclosure_markers() {
        let mut encoded = Vec::new();
        encode_session_data(
            Some(Enclosure {
                beginning: true,
                end: false,
            }),
            &[0xaa, 0xbb],
            &mut encoded,
        )
        .expect("segment must encode");
        assert_eq!(encoded, [1, 3, 25, 1, 1, 0xaa, 0xbb]);
        assert_eq!(
            decode(&encoded),
            SessionDataSpdu {
                enclosure: Some(Enclosure {
                    beginning: true,
                    end: false,
                }),
                user_information: &[0xaa, 0xbb],
            }
        );

        let unsegmented = decode(&[1, 0, 0x61, 0]);
        assert_eq!(unsegmented.enclosure, None);
        assert_eq!(unsegmented.user_information, [0x61, 0]);
    }

    #[test]
    fn rejects_invalid_enclosure_parameters() {
        for (input, expected) in [
            (
                &[1, 3, 25, 1, 4][..],
                SessionDataError::ReservedEnclosureBits(4),
            ),
            (
                &[1, 2, 25, 0][..],
                SessionDataError::InvalidEnclosureLength(0),
            ),
            (
                &[1, 6, 25, 1, 1, 25, 1, 2][..],
                SessionDataError::DuplicateEnclosure,
            ),
            (
                &[1, 3, 99, 1, 0][..],
                SessionDataError::UnexpectedParameter(99),
            ),
        ] {
            let spdu = decode_spdu(input).expect("structurally valid SPDU");
            assert_eq!(decode_session_data(&spdu), Err(expected));
        }
    }

    #[test]
    fn segments_and_reassembles_ssdu() {
        let mut encoded = Vec::new();
        encode_segmented_ssdu(b"abcdefgh", 3, &mut encoded).expect("SSDU must segment");
        assert_eq!(encoded.len(), 3);
        assert_eq!(encoded[0], [1, 3, 25, 1, 1, b'a', b'b', b'c']);
        assert_eq!(encoded[1], [1, 3, 25, 1, 0, b'd', b'e', b'f']);
        assert_eq!(encoded[2], [1, 3, 25, 1, 2, b'g', b'h']);

        let mut reassembler = SessionReassembler::new(8);
        assert_eq!(reassembler.accept(decode(&encoded[0])), Ok(None));
        assert!(reassembler.is_receiving());
        assert_eq!(reassembler.accept(decode(&encoded[1])), Ok(None));
        assert_eq!(
            reassembler.accept(decode(&encoded[2])),
            Ok(Some(b"abcdefgh".to_vec()))
        );
        assert!(!reassembler.is_receiving());
    }

    #[test]
    fn reassembly_errors_are_atomic() {
        let mut reassembler = SessionReassembler::new(3);
        let begin = SessionDataSpdu {
            enclosure: Some(Enclosure {
                beginning: true,
                end: false,
            }),
            user_information: b"ab",
        };
        reassembler.accept(begin).expect("begin segment");
        let oversized_end = SessionDataSpdu {
            enclosure: Some(Enclosure {
                beginning: false,
                end: true,
            }),
            user_information: b"cd",
        };
        assert_eq!(
            reassembler.accept(oversized_end),
            Err(SessionDataError::SsduTooLarge {
                maximum: 3,
                actual: 4,
            })
        );
        assert!(reassembler.is_receiving());
        assert_eq!(
            reassembler.accept(SessionDataSpdu {
                enclosure: Some(Enclosure {
                    beginning: false,
                    end: true,
                }),
                user_information: b"c",
            }),
            Ok(Some(b"abc".to_vec()))
        );
    }
}
