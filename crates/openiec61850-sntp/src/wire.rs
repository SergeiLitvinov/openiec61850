//! Fixed 48-byte unicast packets and integer timestamp arithmetic.
use core::{error::Error, fmt};

/// Explicit basic unicast wire version. No packet-driven downgrade or extension/auth fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NtpVersion {
    /// Basic NTPv3/SNTP header, with the same strict origin/time/source policy as version 4.
    V3,
    /// Basic NTPv4/SNTP header; the default for existing APIs.
    V4,
}
impl NtpVersion {
    /// Exact version bits used in requests and required in responses.
    pub const fn number(self) -> u8 {
        match self {
            Self::V3 => 3,
            Self::V4 => 4,
        }
    }
}

/// NTP 32.32 timestamp; seconds wrap at era boundaries. Zero is unspecified.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NtpTimestamp(pub u64);
impl NtpTimestamp {
    /// Converts nonnegative Unix time to an era-wrapped timestamp, rounding down.
    /// # Errors
    /// Rejects nanoseconds outside one second or a resulting unspecified zero.
    pub fn from_unix(seconds: u64, nanoseconds: u32) -> Result<Self, ProtocolError> {
        if nanoseconds >= 1_000_000_000 {
            return Err(ProtocolError::Timestamp);
        }
        let seconds = seconds.wrapping_add(2_208_988_800) & u64::from(u32::MAX);
        let fraction = (u64::from(nanoseconds) << 32) / 1_000_000_000;
        let result = Self((seconds << 32) | fraction);
        if result.0 == 0 {
            return Err(ProtocolError::Timestamp);
        }
        Ok(result)
    }
    /// Converts to the nearest Unix era using an explicit approximate Unix time.
    /// The hint must be within half an era (68 years); no era is inferred from the OS.
    /// # Errors
    /// Rejects zero, ambiguous half-era, negative Unix time or overflow.
    pub fn to_unix(self, hint_seconds: u64) -> Result<(u64, u32), ProtocolError> {
        if self.0 == 0 {
            return Err(ProtocolError::Timestamp);
        }
        let hint_ntp = i128::from(hint_seconds) + 2_208_988_800;
        let base = (hint_ntp / (1_i128 << 32)) * (1_i128 << 32);
        let mut seconds = base + i128::from(self.0 >> 32);
        let difference = seconds - hint_ntp;
        if difference.abs() == (1_i128 << 31) {
            return Err(ProtocolError::Timestamp);
        }
        if difference > (1_i128 << 31) {
            seconds -= 1_i128 << 32;
        }
        if difference < -(1_i128 << 31) {
            seconds += 1_i128 << 32;
        }
        let unix = u64::try_from(seconds - 2_208_988_800).map_err(|_| ProtocolError::Timestamp)?;
        let fraction = self.0 & u64::from(u32::MAX);
        let nanos = u32::try_from((fraction * 1_000_000_000) >> 32)
            .map_err(|_| ProtocolError::Timestamp)?;
        Ok((unix, nanos))
    }
}

/// Rejected packet or timestamp condition; no packet contents are formatted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// Not exactly 48 bytes; authenticated/extension profiles are unsupported.
    Length,
    /// Reply does not match the configured basic version and unicast server mode.
    Header,
    /// Origin does not match the nonzero timestamp of this request.
    Origin,
    /// Peer is unsynchronized or stratum is outside 1–15.
    Unsynchronized,
    /// Zero/ambiguous/backward timestamps or arithmetic outside the declared range.
    Timestamp,
    /// Calculated round-trip or offset exceeds the application policy.
    TimeLimit,
}
impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SNTP validation: {self:?}")
    }
}
impl Error for ProtocolError {}

/// Unauthenticated measurement, not an instruction to adjust any clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Leap indication 0, 1 or 2 from the server.
    pub leap: u8,
    /// Advertised server stratum 1–15.
    pub stratum: u8,
    /// Opaque reference identifier (not necessarily an IPv4 address).
    pub reference_id: [u8; 4],
    /// Server receive timestamp T2.
    pub receive: NtpTimestamp,
    /// Server transmit timestamp T3.
    pub transmit: NtpTimestamp,
    /// Local destination timestamp T4.
    pub destination: NtpTimestamp,
    /// Signed clock offset in units of 2^-32 seconds, rounded towards zero.
    pub offset_q32: i64,
    /// Signed round-trip delay in units of 2^-32 seconds. Negative estimates are
    /// preserved for application clock-precision policy, not silently trusted.
    pub delay_q32: i64,
    /// Raw signed 16.16 root delay.
    pub root_delay_q16: i32,
    /// Raw unsigned 16.16 root dispersion.
    pub root_dispersion_q16: u32,
}
/// Valid response or correlated server control message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// One unauthenticated time measurement.
    Sample(Sample),
    /// Stratum-zero control message. T2/T3 are deliberately not interpreted.
    Kiss {
        /// Four opaque ASCII code bytes (the client recognizes RATE/DENY/RSTR).
        code: [u8; 4],
        /// Signed server poll exponent for RATE backoff.
        poll: i8,
    },
}

/// Builds a version-4 mode-3 request in fixed caller storage.
/// # Errors
/// Rejects an unspecified transmit timestamp without modifying the destination.
pub fn encode_request(transmit: NtpTimestamp, packet: &mut [u8; 48]) -> Result<(), ProtocolError> {
    encode_request_with_version(transmit, packet, NtpVersion::V4)
}
/// Build a basic unicast request with an explicitly configured version; no automatic negotiation.
/// # Errors
/// Unspecified transmit timestamp, preserving destination bytes on rejection.
pub fn encode_request_with_version(
    transmit: NtpTimestamp,
    packet: &mut [u8; 48],
    version: NtpVersion,
) -> Result<(), ProtocolError> {
    if transmit.0 == 0 {
        return Err(ProtocolError::Timestamp);
    }
    *packet = [0; 48];
    packet[0] = (version.number() << 3) | 3;
    packet[40..48].copy_from_slice(&transmit.0.to_be_bytes());
    Ok(())
}
fn timestamp(packet: &[u8], start: usize) -> NtpTimestamp {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&packet[start..start + 8]);
    NtpTimestamp(u64::from_be_bytes(bytes))
}
fn difference(left: NtpTimestamp, right: NtpTimestamp) -> Result<i64, ProtocolError> {
    let result = i64::from_ne_bytes(left.0.wrapping_sub(right.0).to_ne_bytes());
    // Conservative 34-year pairwise range avoids era ambiguity and second-order overflow.
    if result.unsigned_abs() >= (1_u64 << 62) {
        return Err(ProtocolError::Timestamp);
    }
    Ok(result)
}
/// Validates one unauthenticated unicast response and calculates the four-timestamp
/// offset/delay. The adapter must separately enforce the connected peer identity.
/// # Errors
/// Rejects unsupported trailers/versions/modes, wrong origin, unsynchronized time,
/// unspecified timestamps, backward local/server elapsed time and ambiguous era deltas.
/// Negative *estimated delay* is allowed (local/server clock frequency differences).
pub fn decode_reply(
    packet: &[u8],
    origin: NtpTimestamp,
    destination: NtpTimestamp,
) -> Result<Reply, ProtocolError> {
    decode_reply_with_version(packet, origin, destination, NtpVersion::V4)
}
/// Validate the explicitly selected basic unicast version using the same timestamp/KoD policy.
/// # Errors
/// Same shape/origin/time failures as `decode_reply`; a different version is rejected, never retried.
pub fn decode_reply_with_version(
    packet: &[u8],
    origin: NtpTimestamp,
    destination: NtpTimestamp,
    version: NtpVersion,
) -> Result<Reply, ProtocolError> {
    match parse_reply(packet, origin, version)? {
        ParsedReply::Kiss { code, poll } => Ok(Reply::Kiss { code, poll }),
        ParsedReply::Measurement(packet) => {
            let elapsed = local_elapsed(destination, origin)?;
            measure_reply(packet, origin, destination, elapsed).map(Reply::Sample)
        }
    }
}

pub(crate) enum ParsedReply<'a> {
    Measurement(&'a [u8]),
    Kiss { code: [u8; 4], poll: i8 },
}

pub(crate) fn parse_reply(
    packet: &[u8],
    origin: NtpTimestamp,
    version: NtpVersion,
) -> Result<ParsedReply<'_>, ProtocolError> {
    if packet.len() != 48 {
        return Err(ProtocolError::Length);
    }
    if (packet[0] >> 3) & 7 != version.number() || packet[0] & 7 != 4 {
        return Err(ProtocolError::Header);
    }
    if origin.0 == 0 || timestamp(packet, 24) != origin {
        return Err(ProtocolError::Origin);
    }
    let mut reference_id = [0; 4];
    reference_id.copy_from_slice(&packet[12..16]);
    if packet[1] == 0 {
        return Ok(ParsedReply::Kiss {
            code: reference_id,
            poll: i8::from_ne_bytes([packet[2]]),
        });
    }
    if packet[0] >> 6 == 3 || packet[1] > 15 {
        return Err(ProtocolError::Unsynchronized);
    }
    Ok(ParsedReply::Measurement(packet))
}

pub(crate) fn local_elapsed(
    destination: NtpTimestamp,
    origin: NtpTimestamp,
) -> Result<i64, ProtocolError> {
    let elapsed = difference(destination, origin)?;
    if destination.0 == 0 || elapsed < 0 {
        return Err(ProtocolError::Timestamp);
    }
    Ok(elapsed)
}

pub(crate) fn server_elapsed(
    receive: NtpTimestamp,
    transmit: NtpTimestamp,
) -> Result<i64, ProtocolError> {
    if receive.0 == 0 || transmit.0 == 0 {
        return Err(ProtocolError::Timestamp);
    }
    let server_elapsed = difference(transmit, receive)?;
    if server_elapsed < 0 {
        return Err(ProtocolError::Timestamp);
    }
    Ok(server_elapsed)
}

// Called only with the validated measurement branch of parse_reply.
pub(crate) fn measure_reply(
    packet: &[u8],
    origin: NtpTimestamp,
    destination: NtpTimestamp,
    local_elapsed: i64,
) -> Result<Sample, ProtocolError> {
    let receive = timestamp(packet, 32);
    let transmit = timestamp(packet, 40);
    let server_elapsed = server_elapsed(receive, transmit)?;
    let delay_q32 = local_elapsed - server_elapsed;
    let sum =
        i128::from(difference(receive, origin)?) + i128::from(difference(transmit, destination)?);
    let offset_q32 = i64::try_from(sum / 2).map_err(|_| ProtocolError::Timestamp)?;
    let mut reference_id = [0; 4];
    reference_id.copy_from_slice(&packet[12..16]);
    let mut root_delay = [0; 4];
    root_delay.copy_from_slice(&packet[4..8]);
    let mut root_dispersion = [0; 4];
    root_dispersion.copy_from_slice(&packet[8..12]);
    Ok(Sample {
        leap: packet[0] >> 6,
        stratum: packet[1],
        reference_id,
        receive,
        transmit,
        destination,
        offset_q32,
        delay_q32,
        root_delay_q16: i32::from_be_bytes(root_delay),
        root_dispersion_q16: u32::from_be_bytes(root_dispersion),
    })
}
