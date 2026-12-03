//! Shared RCB attribute and checked bit profiles for every ownership model.
use core::fmt;

/// Local validation failure; queue failures never consume an invocation ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RcbError {
    /// Empty, oversized or non-identifier reference component.
    InvalidReference,
    /// A write targets an observation-only attribute.
    ReadOnly(UrcbAttribute),
    /// The peer returned the wrong MMS alternative for the requested attribute.
    TypeMismatch(UrcbAttribute),
    /// Invalid string, numeric width, reserved bit or bit-string width.
    InvalidValue(UrcbAttribute),
}
impl fmt::Display for RcbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidReference => f.write_str("invalid unbuffered RCB reference"),
            Self::ReadOnly(a) => write!(f, "RCB attribute {a:?} is read-only"),
            Self::TypeMismatch(a) => write!(f, "wrong MMS type for RCB attribute {a:?}"),
            Self::InvalidValue(a) => write!(f, "invalid value for RCB attribute {a:?}"),
        }
    }
}
impl core::error::Error for RcbError {}

/// Eleven common URCB attributes; optional edition-specific attributes are outside this subset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UrcbAttribute {
    /// RptID, VisibleString up to 129 octets.
    ReportId,
    /// RptEna, Boolean.
    ReportEnabled,
    /// Resv, Boolean.
    Reserved,
    /// DatSet, VisibleString up to 129 octets; wire reference retained verbatim.
    DataSet,
    /// ConfRev, read-only unsigned 32-bit value.
    ConfigurationRevision,
    /// OptFlds, ten bits with reserved bit zero.
    OptionalFields,
    /// BufTm, unsigned 32-bit milliseconds.
    BufferTime,
    /// SqNum, read-only unsigned 8-bit value for this unbuffered subset.
    SequenceNumber,
    /// TrgOps, six bits with reserved bit zero.
    TriggerOptions,
    /// IntgPd, unsigned 32-bit milliseconds.
    IntegrityPeriod,
    /// GI, Boolean command; acknowledgement does not imply report delivery.
    GeneralInterrogation,
}
impl UrcbAttribute {
    /// Attribute suffix used in the MMS RP mapping.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReportId => "RptID",
            Self::ReportEnabled => "RptEna",
            Self::Reserved => "Resv",
            Self::DataSet => "DatSet",
            Self::ConfigurationRevision => "ConfRev",
            Self::OptionalFields => "OptFlds",
            Self::BufferTime => "BufTm",
            Self::SequenceNumber => "SqNum",
            Self::TriggerOptions => "TrgOps",
            Self::IntegrityPeriod => "IntgPd",
            Self::GeneralInterrogation => "GI",
        }
    }
}

/// Validated option bits in IEC wire order, including reserved bit 0.
/// Stores ten bits in two octets (MSB first), with the six low padding bits zero.
/// Peer-specific support and restrictions while enabled remain peer decisions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReportOptions(pub(crate) [u8; 2]);
impl ReportOptions {
    #[must_use]
    #[cfg(feature = "alloc")]
    pub(crate) const fn with_recovery_fields(mut self, buffered: bool) -> Self {
        self.0[0] |= 0x58;
        self.0[1] |= 0x80;
        if buffered {
            self.0[0] |= 3;
        }
        self
    }
    /// Validate exact wire bits. Reserved bit 0 and padding must be zero.
    /// # Errors
    /// Returns `InvalidValue(OptionalFields)` for reserved or padding bits.
    pub fn from_wire(bytes: [u8; 2]) -> Result<Self, RcbError> {
        if bytes[0] & 0x80 != 0 || bytes[1] & 0x3f != 0 {
            return Err(RcbError::InvalidValue(UrcbAttribute::OptionalFields));
        }
        Ok(Self(bytes))
    }
    /// Ten meaningful bits, MSB first; does not include the BER unused-bit count.
    #[must_use]
    pub const fn wire_bytes(self) -> [u8; 2] {
        self.0
    }
}
/// Validated trigger bits in IEC wire order: reserved, dchg, qchg, dupd, integrity, GI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TriggerOptions(pub(crate) u8);
impl TriggerOptions {
    #[must_use]
    #[cfg(feature = "alloc")]
    pub(crate) const fn with_gi(mut self) -> Self {
        self.0 |= 4;
        self
    }

    /// Validate six bits; reserved bit 0 and two low padding bits must be zero.
    /// # Errors
    /// Returns `InvalidValue(TriggerOptions)` for reserved or padding bits.
    pub fn from_wire(byte: u8) -> Result<Self, RcbError> {
        if byte & 0x83 != 0 {
            return Err(RcbError::InvalidValue(UrcbAttribute::TriggerOptions));
        }
        Ok(Self(byte))
    }
    /// Six meaningful bits, MSB first; does not include the BER unused-bit count.
    #[must_use]
    pub const fn wire_byte(self) -> u8 {
        self.0
    }
    /// Intersect declaration change/update flags with enabled RCB/LCB triggers.
    /// `changed` describes the bound value; `updated` is the explicit update footprint.
    /// Integrity/GI never arise from a value update. Returns combined wire reason bits,
    /// or None when no enabled declaration trigger applies.
    #[must_use]
    pub const fn change_reason(
        self,
        declaration: Self,
        changed: bool,
        updated: bool,
    ) -> Option<u8> {
        let observed = (if changed { 0x60 } else { 0 }) | (if updated { 0x10 } else { 0 });
        let reason = self.0 & declaration.0 & observed;
        if reason == 0 { None } else { Some(reason) }
    }
}

/// Buffered-only fields plus attributes common to both report classes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrcbAttribute {
    /// Common attribute; Reserved and SequenceNumber are rejected (use buffered variants).
    Common(UrcbAttribute),
    /// Buffered sixteen-bit sequence number, read-only.
    SequenceNumber,
    /// EntryID used to inspect/select a buffered resume position.
    EntryId,
    /// TimeOfEntry, read-only six-octet binary time.
    TimeOfEntry,
    /// PurgeBuf command; never issued implicitly.
    PurgeBuffer,
    /// Optional ResvTms field; negative one denotes indefinite reservation where supported.
    ReservationTime,
    /// Optional read-only Owner octets.
    Owner,
}
impl BrcbAttribute {
    pub(crate) fn name(self) -> Result<&'static str, &'static str> {
        Ok(match self {
            Self::Common(UrcbAttribute::Reserved | UrcbAttribute::SequenceNumber) => {
                return Err("use buffered RCB attribute");
            }
            Self::Common(a) => a.name(),
            Self::SequenceNumber => "SqNum",
            Self::EntryId => "EntryID",
            Self::TimeOfEntry => "TimeofEntry",
            Self::PurgeBuffer => "PurgeBuf",
            Self::ReservationTime => "ResvTms",
            Self::Owner => "Owner",
        })
    }
}
