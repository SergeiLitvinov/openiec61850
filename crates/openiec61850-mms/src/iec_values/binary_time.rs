//! Exact MMS TimeOfDay, with an explicitly selected UTC calendar interpretation.
use crate::data::BorrowedData;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

/// Refusal of the bounded, millisecond-exact BinaryTime UTC profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinaryTimeError {
    /// MMS alternative is not BinaryTime.
    Kind,
    /// Raw width is neither four nor six octets.
    Width,
    /// Milliseconds since midnight are outside 0..86400000.
    MillisecondsOfDay,
    /// Four-octet TimeOfDay has no date.
    DateUnavailable,
    /// Invalid RFC3339 syntax, calendar date, or unsupported leap second/unknown offset.
    Calendar,
    /// Fraction is not exactly representable in milliseconds or exceeds nine digits.
    Precision,
    /// UTC instant is outside the unsigned 16-bit day range beginning 1984-01-01.
    Range,
}
impl core::fmt::Display for BinaryTimeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MMS BinaryTime UTC: {self:?}")
    }
}
impl core::error::Error for BinaryTimeError {}

/// Copied four/six-octet TimeOfDay. UTC conversion is an explicit caller-selected profile;
/// neither clock synchronization, timezone nor source quality is carried by this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MmsBinaryTime {
    raw: [u8; 6],
    length: u8,
}
impl MmsBinaryTime {
    /// Unix milliseconds of the MMS day epoch, 1984-01-01T00:00:00Z.
    pub const UNIX_EPOCH_MS: u64 = 441_763_200_000;
    /// Last representable UTC millisecond, inclusive.
    pub const MAX_UNIX_MS: u64 = Self::UNIX_EPOCH_MS + 65_536 * 86_400_000 - 1;

    /// Select only the MMS BinaryTime alternative.
    /// # Errors
    /// Wrong kind, width, or milliseconds outside a day.
    pub fn from_data(value: BorrowedData<'_>) -> Result<Self, BinaryTimeError> {
        let BorrowedData::BinaryTime(raw) = value else {
            return Err(BinaryTimeError::Kind);
        };
        Self::from_octets(raw)
    }
    /// Copy and validate four/six raw TimeOfDay octets; no BER framing is accepted.
    /// # Errors
    /// Invalid width or milliseconds outside a day.
    pub fn from_octets(bytes: &[u8]) -> Result<Self, BinaryTimeError> {
        let length = match bytes.len() {
            4 => 4,
            6 => 6,
            _ => return Err(BinaryTimeError::Width),
        };
        let mut raw = [0; 6];
        raw[..bytes.len()].copy_from_slice(bytes);
        let value = Self { raw, length };
        if value.milliseconds_since_midnight() >= 86_400_000 {
            return Err(BinaryTimeError::MillisecondsOfDay);
        }
        Ok(value)
    }
    /// Original octets, with no invented day for the four-octet variant.
    pub fn octets(&self) -> &[u8] {
        &self.raw[..usize::from(self.length)]
    }
    /// Exact milliseconds since midnight.
    pub const fn milliseconds_since_midnight(self) -> u32 {
        u32::from_be_bytes([self.raw[0], self.raw[1], self.raw[2], self.raw[3]])
    }
    /// Day count from 1984-01-01, absent in four-octet values.
    pub const fn days_since_epoch(self) -> Option<u16> {
        if self.length == 6 {
            Some(u16::from_be_bytes([self.raw[4], self.raw[5]]))
        } else {
            None
        }
    }
    /// Interpret the encoded date/time using the explicitly selected UTC profile.
    /// # Errors
    /// Date is absent in a four-octet value; no host date is substituted.
    pub fn unix_milliseconds_utc(self) -> Result<u64, BinaryTimeError> {
        let days = self
            .days_since_epoch()
            .ok_or(BinaryTimeError::DateUnavailable)?;
        Ok(Self::UNIX_EPOCH_MS
            + u64::from(days) * 86_400_000
            + u64::from(self.milliseconds_since_midnight()))
    }
    /// Encode an exact UTC Unix millisecond as six octets, refusing clamp/wrap.
    /// # Errors
    /// Before the epoch or beyond day 65535.
    pub fn from_unix_milliseconds_utc(unix_ms: u64) -> Result<Self, BinaryTimeError> {
        if !(Self::UNIX_EPOCH_MS..=Self::MAX_UNIX_MS).contains(&unix_ms) {
            return Err(BinaryTimeError::Range);
        }
        let elapsed = unix_ms - Self::UNIX_EPOCH_MS;
        let days = u16::try_from(elapsed / 86_400_000).map_err(|_| BinaryTimeError::Range)?;
        let millis = u32::try_from(elapsed % 86_400_000).map_err(|_| BinaryTimeError::Range)?;
        let mut raw = [0; 6];
        raw[..4].copy_from_slice(&millis.to_be_bytes());
        raw[4..].copy_from_slice(&days.to_be_bytes());
        Ok(Self { raw, length: 6 })
    }
    /// Parse bounded ASCII RFC3339 with known Z/numeric offset, normalized to UTC.
    /// Fractions have 1..9 digits and must represent whole milliseconds exactly.
    /// # Errors
    /// Invalid calendar/profile, unknown -00:00 offset, leap second, submillisecond precision,
    /// or normalized UTC instant outside the day range. Never silently rounds or truncates.
    pub fn from_rfc3339_utc(text: &str) -> Result<Self, BinaryTimeError> {
        let bytes = text.as_bytes();
        if !(20..=35).contains(&bytes.len())
            || !text.is_ascii()
            || bytes.get(17..19) == Some(b"60")
            || text.ends_with("-00:00")
        {
            return Err(BinaryTimeError::Calendar);
        }
        if bytes[19] == b'.' {
            let count = bytes[20..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
            if count == 0 || count > 9 || bytes[20..20 + count].iter().skip(3).any(|b| *b != b'0') {
                return Err(BinaryTimeError::Precision);
            }
        }
        let instant =
            OffsetDateTime::parse(text, &Rfc3339).map_err(|_| BinaryTimeError::Calendar)?;
        let nanos = instant.unix_timestamp_nanos();
        if nanos % 1_000_000 != 0 {
            return Err(BinaryTimeError::Precision);
        }
        let millis = u64::try_from(nanos / 1_000_000).map_err(|_| BinaryTimeError::Range)?;
        Self::from_unix_milliseconds_utc(millis)
    }
    /// Format canonical UTC `YYYY-MM-DDTHH:MM:SS.mmmZ`, without allocation or NUL.
    /// # Errors
    /// Four-octet input has no date.
    pub fn to_rfc3339_utc(self) -> Result<[u8; 24], BinaryTimeError> {
        let nanos = i128::from(self.unix_milliseconds_utc()?) * 1_000_000;
        let date =
            OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| BinaryTimeError::Range)?;
        let mut out = *b"0000-00-00T00:00:00.000Z";
        decimal(
            &mut out[..4],
            u32::try_from(date.year()).map_err(|_| BinaryTimeError::Range)?,
        );
        decimal(&mut out[5..7], u32::from(date.month() as u8));
        decimal(&mut out[8..10], u32::from(date.day()));
        decimal(&mut out[11..13], u32::from(date.hour()));
        decimal(&mut out[14..16], u32::from(date.minute()));
        decimal(&mut out[17..19], u32::from(date.second()));
        decimal(&mut out[20..23], u32::from(date.millisecond()));
        Ok(out)
    }
}
fn decimal(out: &mut [u8], mut number: u32) {
    for byte in out.iter_mut().rev() {
        *byte = b'0' + u8::try_from(number % 10).unwrap_or(0);
        number /= 10;
    }
}
