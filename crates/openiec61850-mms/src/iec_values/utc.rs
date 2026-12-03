//! Exact UTC fields and integer rational conversion, without a host clock or floating point.
use super::IecValueError;
use crate::data::{BorrowedData, DataError};
/// Explicit quantization of an application clock to the 24-bit wire fraction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UtcRounding {
    /// Never encode an instant later than the supplied instant.
    Floor,
    /// Never encode an instant earlier than the supplied instant; may carry a second.
    Ceiling,
}
/// Refusal to construct a timestamp; no saturation or epoch wrap occurs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UtcConstructionError {
    /// Seconds or a rounding carry exceed the unsigned 32-bit epoch.
    Range,
    /// Fractional nanoseconds must be below one billion.
    Nanoseconds,
}
impl core::fmt::Display for UtcConstructionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UTC construction: {self:?}")
    }
}
impl core::error::Error for UtcConstructionError {}
/// Copied eight-octet UTC scalar. Parsing does not establish synchronization or source trust.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IecUtcTime {
    raw: [u8; 8],
}
impl IecUtcTime {
    /// Construct from Unix seconds/nanoseconds with explicit raw quality and rounding.
    /// No clock read, synchronization, leap correction or quality improvement occurs.
    /// All quality bits, including reserved accuracy codes, are preserved for inspection.
    /// # Errors
    /// Invalid nanoseconds, epoch overflow or a ceiling carry beyond the last second.
    pub fn from_unix_parts(
        seconds: u64,
        nanoseconds: u32,
        quality: u8,
        rounding: UtcRounding,
    ) -> Result<Self, UtcConstructionError> {
        if nanoseconds >= 1_000_000_000 {
            return Err(UtcConstructionError::Nanoseconds);
        }
        let mut seconds = u32::try_from(seconds).map_err(|_| UtcConstructionError::Range)?;
        let numerator = u64::from(nanoseconds) * u64::from(Self::FRACTION_DENOMINATOR);
        let fraction = match rounding {
            UtcRounding::Floor => numerator / 1_000_000_000,
            UtcRounding::Ceiling => numerator.div_ceil(1_000_000_000),
        };
        let fraction = if fraction == u64::from(Self::FRACTION_DENOMINATOR) {
            seconds = seconds.checked_add(1).ok_or(UtcConstructionError::Range)?;
            0
        } else {
            u32::try_from(fraction).map_err(|_| UtcConstructionError::Range)?
        };
        let mut raw = [0; 8];
        raw[..4].copy_from_slice(&seconds.to_be_bytes());
        raw[4..7].copy_from_slice(&fraction.to_be_bytes()[1..]);
        raw[7] = quality;
        Ok(Self { raw })
    }
    /// Construct from Unix milliseconds, preserving the explicit quality/rounding policy.
    /// # Errors
    /// Epoch overflow or rounding carry outside the wire range.
    pub fn from_unix_milliseconds(
        milliseconds: u64,
        quality: u8,
        rounding: UtcRounding,
    ) -> Result<Self, UtcConstructionError> {
        Self::from_unix_parts(
            milliseconds / 1000,
            u32::try_from(milliseconds % 1000).map_err(|_| UtcConstructionError::Range)?
                * 1_000_000,
            quality,
            rounding,
        )
    }
    /// Exact denominator for the 24-bit seconds fraction and fractional-nanosecond remainder.
    pub const FRACTION_DENOMINATOR: u32 = 1 << 24;
    /// Calendar-quality issue bit: source declares clock failure.
    pub const CLOCK_FAILURE: u32 = 1;
    /// Calendar-quality issue bit: source declares its clock is not synchronized.
    pub const NOT_SYNCHRONIZED: u32 = 2;
    /// Calendar-quality issue bit: leap-seconds-known is clear.
    pub const LEAP_SECONDS_UNKNOWN: u32 = 4;
    /// Calendar-quality issue bit: accuracy code is unspecified (31).
    pub const ACCURACY_UNSPECIFIED: u32 = 8;
    /// Calendar-quality issue bit: accuracy code 25..=30 is outside this profile's defined range.
    pub const ACCURACY_RESERVED: u32 = 16;
    /// Interpret only MMS UtcTime with exactly eight octets; no epoch/clock quality is invented.
    /// Reserved/unspecified accuracy stays inspectable with explicit calendar issues.
    /// # Errors
    /// Wrong Data alternative or UTC width; no scalar is published on refusal.
    pub fn from_data(value: BorrowedData<'_>) -> Result<Self, IecValueError> {
        let BorrowedData::UtcTime(raw) = value else {
            return Err(IecValueError::Kind);
        };
        Self::from_octets(raw)
    }
    /// Inspect an explicitly selected raw eight-octet UTC field, such as GOOSE t or SV RefrTm.
    /// # Errors
    /// Width differs from eight; no epoch or time quality is synthesized.
    pub fn from_octets(raw: &[u8]) -> Result<Self, IecValueError> {
        Ok(Self {
            raw: raw
                .try_into()
                .map_err(|_| IecValueError::Data(DataError::InvalidUtcTime))?,
        })
    }
    /// All original seconds/fraction/quality bytes, unchanged.
    pub const fn raw(self) -> [u8; 8] {
        self.raw
    }
    /// Unsigned seconds since the Unix epoch; no additional era or leap correction is inferred.
    pub const fn seconds(self) -> u32 {
        u32::from_be_bytes([self.raw[0], self.raw[1], self.raw[2], self.raw[3]])
    }
    /// Exact fraction numerator, 0..=16777215, over FRACTION_DENOMINATOR.
    pub const fn fraction(self) -> u32 {
        u32::from_be_bytes([0, self.raw[4], self.raw[5], self.raw[6]])
    }
    /// Entire original quality octet, including reserved/unspecified accuracy values.
    pub const fn quality(self) -> u8 {
        self.raw[7]
    }
    /// Source's leap-seconds-known flag; no leap table is applied.
    pub const fn leap_seconds_known(self) -> bool {
        self.quality() & 0x80 != 0
    }
    /// Source-declared clock failure.
    pub const fn clock_failure(self) -> bool {
        self.quality() & 0x40 != 0
    }
    /// Source-declared not-synchronized flag; a clear bit is not independent sync evidence.
    pub const fn clock_not_synchronized(self) -> bool {
        self.quality() & 0x20 != 0
    }
    /// Raw five-bit precision code: 0..=24 defined,25..=30 reserved,31 unspecified.
    pub const fn accuracy(self) -> u8 {
        self.quality() & 0x1f
    }
    /// Fractional nanoseconds rounded down; the exact original numerator remains available.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "24-bit fraction scaled below one billion fits u32"
    )]
    pub const fn nanoseconds_floor(self) -> u32 {
        ((self.fraction() as u64 * 1_000_000_000) >> 24) as u32
    }
    /// Remaining subnanosecond numerator over FRACTION_DENOMINATOR, without rounding loss.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Remainder modulo 2^24 fits u32"
    )]
    pub const fn subnanosecond_numerator(self) -> u32 {
        ((self.fraction() as u64 * 1_000_000_000) % Self::FRACTION_DENOMINATOR as u64) as u32
    }
    /// Epoch nanoseconds rounded down; every u32-second input fits u64 and i64.
    pub const fn unix_nanoseconds_floor(self) -> u64 {
        self.seconds() as u64 * 1_000_000_000 + self.nanoseconds_floor() as u64
    }
    /// Epoch milliseconds rounded down. Inspect quality separately before using this value.
    pub const fn unix_milliseconds_floor(self) -> u64 {
        self.unix_nanoseconds_floor() / 1_000_000
    }
    /// Whether unsigned seconds fit a signed 32-bit calendar consumer. No host cast is made.
    pub const fn seconds_fit_signed32(self) -> bool {
        self.seconds() <= 0x7fff_ffff
    }
    /// Mechanical source-quality issues for calendar display, not an application admission gate.
    /// Zero means none of the listed wire issues; it does not prove clock synchronization,
    /// authenticity, leap-table agreement or the consumer's platform/timezone/date range.
    pub const fn calendar_issues(self) -> u32 {
        let mut issues = 0;
        if self.clock_failure() {
            issues |= Self::CLOCK_FAILURE;
        }
        if self.clock_not_synchronized() {
            issues |= Self::NOT_SYNCHRONIZED;
        }
        if !self.leap_seconds_known() {
            issues |= Self::LEAP_SECONDS_UNKNOWN;
        }
        if self.accuracy() == 31 {
            issues |= Self::ACCURACY_UNSPECIFIED;
        } else if self.accuracy() > 24 {
            issues |= Self::ACCURACY_RESERVED;
        }
        issues
    }
}
