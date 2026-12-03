//! Deterministic MMS payload capture and replay support.
//!
//! The format stores already-reassembled MMS PDUs rather than link- or transport-layer packets.
//! Encoded transcripts contain the original payloads. Treat them as application data.
//! Standard baseline: ISO 9506-2:2003, Edition 2. Verification: `TEST-HARNESS`.

#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

const MAGIC: &[u8; 4] = b"OMR1";
const HEADER_LENGTH: usize = 17;

/// Direction of one recorded MMS payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Direction {
    /// Payload sent by the MMS client.
    ClientToServer = 0,
    /// Payload sent by the MMS server.
    ServerToClient = 1,
}

impl TryFrom<u8> for Direction {
    type Error = ReplayError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::ClientToServer),
            1 => Ok(Self::ServerToClient),
            _ => Err(ReplayError::InvalidDirection(value)),
        }
    }
}

/// One borrowed MMS transcript record.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Record<'a> {
    /// Monotonic offset from capture start, in microseconds.
    pub timestamp_micros: u64,
    /// Payload direction.
    pub direction: Direction,
    /// Complete encoded MMS PDU.
    pub payload: &'a [u8],
}

impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("timestamp_micros", &self.timestamp_micros)
            .field("direction", &self.direction)
            .field("payload_len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// Resource limits for transcript encoding and decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayLimits {
    /// Maximum complete transcript size.
    pub max_capture_size: usize,
    /// Maximum number of records.
    pub max_records: usize,
    /// Maximum payload length of one record.
    pub max_payload_size: usize,
}

impl Default for ReplayLimits {
    fn default() -> Self {
        Self {
            max_capture_size: 64 * 1024 * 1024,
            max_records: 100_000,
            max_payload_size: 1024 * 1024,
        }
    }
}

/// Transcript format, limit, or replay mismatch error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplayError {
    /// Capture magic or format version is unsupported.
    InvalidMagic,
    /// A record header or payload is incomplete.
    Truncated,
    /// Direction byte is undefined.
    InvalidDirection(u8),
    /// Timestamps are not monotonically non-decreasing.
    NonMonotonicTimestamp {
        /// Timestamp of the preceding record.
        previous: u64,
        /// Timestamp of the current record.
        current: u64,
    },
    /// A configured resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
    /// Replay expected another direction.
    DirectionMismatch {
        /// Recorded direction.
        expected: Direction,
        /// Direction supplied by the test.
        actual: Direction,
    },
    /// Replay payload differs from the recorded bytes.
    PayloadMismatch,
    /// No records remain.
    EndOfCapture,
}

impl fmt::Display for ReplayError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => formatter.write_str("invalid MMS replay magic"),
            Self::Truncated => formatter.write_str("truncated MMS replay capture"),
            Self::InvalidDirection(value) => write!(formatter, "invalid replay direction {value}"),
            Self::NonMonotonicTimestamp { previous, current } => write!(
                formatter,
                "replay timestamp {current} precedes previous timestamp {previous}"
            ),
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "replay {resource} exceeds limit {limit}")
            }
            Self::DirectionMismatch { expected, actual } => write!(
                formatter,
                "replay direction {actual:?} differs from recorded {expected:?}"
            ),
            Self::PayloadMismatch => formatter.write_str("replay payload differs from capture"),
            Self::EndOfCapture => formatter.write_str("end of MMS replay capture"),
        }
    }
}

impl Error for ReplayError {}

fn validate_records(records: &[Record<'_>], limits: ReplayLimits) -> Result<usize, ReplayError> {
    if records.len() > limits.max_records {
        return Err(ReplayError::ResourceLimitExceeded {
            resource: "record count",
            limit: limits.max_records,
        });
    }
    let mut encoded_length = MAGIC.len();
    let mut previous = None;
    for record in records {
        if record.payload.len() > limits.max_payload_size {
            return Err(ReplayError::ResourceLimitExceeded {
                resource: "payload size",
                limit: limits.max_payload_size,
            });
        }
        if let Some(previous) = previous.filter(|previous| record.timestamp_micros < *previous) {
            return Err(ReplayError::NonMonotonicTimestamp {
                previous,
                current: record.timestamp_micros,
            });
        }
        previous = Some(record.timestamp_micros);
        encoded_length = encoded_length
            .checked_add(HEADER_LENGTH)
            .and_then(|length| length.checked_add(record.payload.len()))
            .ok_or(ReplayError::ResourceLimitExceeded {
                resource: "capture size",
                limit: limits.max_capture_size,
            })?;
    }
    if encoded_length > limits.max_capture_size {
        return Err(ReplayError::ResourceLimitExceeded {
            resource: "capture size",
            limit: limits.max_capture_size,
        });
    }
    Ok(encoded_length)
}

/// Encodes records atomically using default limits.
///
/// # Errors
///
/// Returns [`ReplayError`] for non-monotonic timestamps or exceeded limits.
pub fn encode(records: &[Record<'_>], output: &mut Vec<u8>) -> Result<(), ReplayError> {
    encode_with_limits(records, ReplayLimits::default(), output)
}

/// Encodes records atomically using explicit limits.
///
/// # Errors
///
/// Returns [`ReplayError`] for non-monotonic timestamps or exceeded limits.
pub fn encode_with_limits(
    records: &[Record<'_>],
    limits: ReplayLimits,
    output: &mut Vec<u8>,
) -> Result<(), ReplayError> {
    let length = validate_records(records, limits)?;
    let mut encoded = Vec::with_capacity(length);
    encoded.extend_from_slice(MAGIC);
    for record in records {
        encoded.extend_from_slice(&record.timestamp_micros.to_be_bytes());
        encoded.push(record.direction as u8);
        let payload_length = u64::try_from(record.payload.len()).map_err(|_| {
            ReplayError::ResourceLimitExceeded {
                resource: "payload size",
                limit: limits.max_payload_size,
            }
        })?;
        encoded.extend_from_slice(&payload_length.to_be_bytes());
        encoded.extend_from_slice(record.payload);
    }
    output.extend_from_slice(&encoded);
    Ok(())
}

/// Decodes a transcript without copying payloads using default limits.
///
/// # Errors
///
/// Returns [`ReplayError`] for malformed input or exceeded limits.
pub fn decode(input: &[u8]) -> Result<Vec<Record<'_>>, ReplayError> {
    decode_with_limits(input, ReplayLimits::default())
}

/// Decodes a transcript without copying payloads using explicit limits.
///
/// # Errors
///
/// Returns [`ReplayError`] for malformed input or exceeded limits.
pub fn decode_with_limits(
    input: &[u8],
    limits: ReplayLimits,
) -> Result<Vec<Record<'_>>, ReplayError> {
    if input.len() > limits.max_capture_size {
        return Err(ReplayError::ResourceLimitExceeded {
            resource: "capture size",
            limit: limits.max_capture_size,
        });
    }
    let mut input = input.strip_prefix(MAGIC).ok_or(ReplayError::InvalidMagic)?;
    let mut records = Vec::new();
    let mut previous = None;
    while !input.is_empty() {
        if records.len() >= limits.max_records {
            return Err(ReplayError::ResourceLimitExceeded {
                resource: "record count",
                limit: limits.max_records,
            });
        }
        if input.len() < HEADER_LENGTH {
            return Err(ReplayError::Truncated);
        }
        let timestamp_micros =
            u64::from_be_bytes(input[..8].try_into().map_err(|_| ReplayError::Truncated)?);
        let direction = Direction::try_from(input[8])?;
        let payload_length = u64::from_be_bytes(
            input[9..17]
                .try_into()
                .map_err(|_| ReplayError::Truncated)?,
        );
        let payload_length =
            usize::try_from(payload_length).map_err(|_| ReplayError::ResourceLimitExceeded {
                resource: "payload size",
                limit: limits.max_payload_size,
            })?;
        if payload_length > limits.max_payload_size {
            return Err(ReplayError::ResourceLimitExceeded {
                resource: "payload size",
                limit: limits.max_payload_size,
            });
        }
        if let Some(previous) = previous.filter(|previous| timestamp_micros < *previous) {
            return Err(ReplayError::NonMonotonicTimestamp {
                previous,
                current: timestamp_micros,
            });
        }
        input = &input[HEADER_LENGTH..];
        let payload = input.get(..payload_length).ok_or(ReplayError::Truncated)?;
        input = &input[payload_length..];
        records.push(Record {
            timestamp_micros,
            direction,
            payload,
        });
        previous = Some(timestamp_micros);
    }
    Ok(records)
}

/// Cursor for deterministic, ordered transcript assertions.
#[derive(Clone)]
pub struct Replay<'a> {
    records: &'a [Record<'a>],
    position: usize,
}

impl fmt::Debug for Replay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Replay")
            .field("position", &self.position)
            .field("remaining", &self.remaining())
            .finish()
    }
}

impl<'a> Replay<'a> {
    /// Creates a cursor at the first record.
    pub fn new(records: &'a [Record<'a>]) -> Self {
        Self {
            records,
            position: 0,
        }
    }

    /// Returns the number of records not yet consumed.
    pub fn remaining(&self) -> usize {
        self.records.len().saturating_sub(self.position)
    }

    /// Returns and consumes the next recorded PDU.
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError::EndOfCapture`] when no record remains.
    pub fn next_record(&mut self) -> Result<Record<'a>, ReplayError> {
        let record = self
            .records
            .get(self.position)
            .copied()
            .ok_or(ReplayError::EndOfCapture)?;
        self.position += 1;
        Ok(record)
    }

    /// Verifies and consumes the next direction and payload atomically.
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError`] at end-of-capture or when direction/payload differs. A mismatch
    /// does not advance the cursor.
    pub fn expect(&mut self, direction: Direction, payload: &[u8]) -> Result<u64, ReplayError> {
        let record = self
            .records
            .get(self.position)
            .copied()
            .ok_or(ReplayError::EndOfCapture)?;
        if record.direction != direction {
            return Err(ReplayError::DirectionMismatch {
                expected: record.direction,
                actual: direction,
            });
        }
        if record.payload != payload {
            return Err(ReplayError::PayloadMismatch);
        }
        self.position += 1;
        Ok(record.timestamp_micros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORDS: [Record<'static>; 2] = [
        Record {
            timestamp_micros: 0,
            direction: Direction::ClientToServer,
            payload: &[0x85, 0x01, 0x01],
        },
        Record {
            timestamp_micros: 25,
            direction: Direction::ServerToClient,
            payload: &[0x86, 0x01, 0x01],
        },
    ];

    #[test]
    fn round_trips_zero_copy_transcript() {
        let mut encoded = Vec::new();
        encode(&RECORDS, &mut encoded).expect("capture encode");
        let decoded = decode(&encoded).expect("capture decode");
        assert_eq!(decoded, RECORDS);
        assert!(decoded[0].payload.as_ptr() >= encoded.as_ptr());
        assert!(decoded[0].payload.as_ptr() < encoded[encoded.len()..].as_ptr());
        let record = std::format!("{:?}", decoded[0]);
        assert!(record.contains("payload_len: 3"));
        assert!(!record.contains("payload:"));
        let mut replay = Replay::new(&decoded);
        assert_eq!(replay.next_record().unwrap().payload, RECORDS[0].payload);
        let cursor = std::format!("{replay:#?}");
        assert!(cursor.contains("remaining: 1"));
        assert!(!cursor.contains("records:"));
    }

    #[test]
    fn replay_mismatch_is_atomic() {
        let mut replay = Replay::new(&RECORDS);
        assert_eq!(
            replay.expect(Direction::ServerToClient, RECORDS[0].payload),
            Err(ReplayError::DirectionMismatch {
                expected: Direction::ClientToServer,
                actual: Direction::ServerToClient,
            })
        );
        assert_eq!(replay.remaining(), 2);
        assert_eq!(
            replay.expect(Direction::ClientToServer, RECORDS[0].payload),
            Ok(0)
        );
        assert_eq!(replay.next_record(), Ok(RECORDS[1]));
        assert_eq!(replay.next_record(), Err(ReplayError::EndOfCapture));
    }

    #[test]
    fn rejects_truncation_limits_and_non_monotonic_records_atomically() {
        let mut output = vec![0xaa];
        let reversed = [RECORDS[1], RECORDS[0]];
        assert!(matches!(
            encode(&reversed, &mut output),
            Err(ReplayError::NonMonotonicTimestamp { .. })
        ));
        assert_eq!(output, [0xaa]);

        let limits = ReplayLimits {
            max_payload_size: 2,
            ..ReplayLimits::default()
        };
        assert!(matches!(
            encode_with_limits(&RECORDS, limits, &mut output),
            Err(ReplayError::ResourceLimitExceeded { .. })
        ));

        let mut encoded = Vec::new();
        encode(&RECORDS, &mut encoded).expect("capture encode");
        encoded.pop();
        assert_eq!(decode(&encoded), Err(ReplayError::Truncated));
    }
}
