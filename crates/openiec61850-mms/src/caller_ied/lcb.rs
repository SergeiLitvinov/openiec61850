//! Explicit provisional LG client profile over the original MMS client. No journal continuity is inferred.
use super::rcb::TriggerOptions;
use crate::{
    data::BorrowedData,
    variable_access::{BorrowedAccessResult, BorrowedAccessResults, ObjectName},
};
use core::{error::Error, fmt};
mod lifecycle;
pub use lifecycle::*;
mod session;
pub use session::*;
/// Exact LG attribute supported by this fixed-engineering endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerLcbAttribute {
    /// LogEna.
    Enabled,
    /// DatSet, writable only with an explicit destination catalog.
    DataSet,
    /// LogRef, writable only with an explicit destination catalog.
    LogReference,
    /// TrgOps, six wire bits.
    Triggers,
    /// IntgPd, unsigned32 milliseconds.
    Period,
    /// OldEntr, actual oldest retained opaque ID.
    OldEntry,
    /// NewEntr, actual newest retained opaque ID.
    NewEntry,
    /// OldEntrTm, actual oldest occurrence time.
    OldTime,
    /// NewEntrTm, actual newest occurrence time.
    NewTime,
}
impl CallerLcbAttribute {
    /// Canonical mapped suffix shared by clients and this endpoint.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Enabled => "LogEna",
            Self::DataSet => "DatSet",
            Self::LogReference => "LogRef",
            Self::Triggers => "TrgOps",
            Self::Period => "IntgPd",
            Self::OldEntry => "OldEntr",
            Self::NewEntry => "NewEntr",
            Self::OldTime => "OldEntrTm",
            Self::NewTime => "NewEntrTm",
        }
    }
}

/// Explicit application-selected edition. It is not discovered from a peer number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerLcbEdition {
    /// Edition 1, provisional LG mapping.
    One,
    /// Edition 2, provisional LG mapping.
    Two,
    /// Edition 2.1, provisional LG mapping.
    TwoOne,
}
/// Immutable bounded profile. No unsupported error mapping or metadata width is guessed.
#[derive(Clone, Copy, Debug)]
pub struct CallerLcbProfile {
    /// Explicit edition; normative interoperability remains separately verified.
    pub edition: CallerLcbEdition,
    /// Request all four optional history metadata attributes when true.
    pub metadata: bool,
    /// Application byte bound for each opaque EntryID; positive.
    pub maximum_entry_id: usize,
    /// Exact selected MMS binary time width, 4 or 6. No conversion or ordering is inferred.
    pub time_octets: usize,
    /// Only this explicitly selected optional-field error is classified Unsupported.
    /// Other optional DataAccessErrors stay Access; None guesses no unsupported code.
    pub optional_unsupported: Option<i64>,
}
impl CallerLcbProfile {
    /// Validate explicit finite metadata limits.
    /// # Errors
    /// Zero opaque-ID bound or unsupported binary-time width.
    pub fn validate(self) -> Result<(), CallerLcbError> {
        if self.maximum_entry_id == 0 || !matches!(self.time_octets, 4 | 6) {
            Err(CallerLcbError::Profile)
        } else {
            Ok(())
        }
    }
    /// Explicit request count; a Read is an observation, not a changing-peer atomic snapshot.
    pub const fn field_count(self) -> usize {
        if self.metadata { 9 } else { 5 }
    }
}
/// Checked application address using the existing conservative identifier subset.
#[derive(Clone, Copy, Debug)]
pub struct CallerLcbReference<'a> {
    domain: &'a str,
    node: &'a str,
    name: &'a str,
}
fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
impl<'a> CallerLcbReference<'a> {
    /// Validate explicit domain/LN/LCB components before any request.
    /// # Errors
    /// Invalid identifiers or insufficient 64-octet mapped suffix headroom.
    pub fn new(domain: &'a str, node: &'a str, name: &'a str) -> Result<Self, CallerLcbError> {
        if ![domain, node, name].into_iter().all(identifier) || node.len() + name.len() + 14 > 64 {
            return Err(CallerLcbError::Reference);
        }
        Ok(Self { domain, node, name })
    }
    /// Exact original MMS domain.
    pub const fn domain(self) -> &'a str {
        self.domain
    }
    /// Build a complete LG attribute without modifying short output.
    /// # Errors
    /// Identifier or whole item storage bound exceeded.
    pub fn attribute_into<'m>(
        self,
        attribute: CallerLcbAttribute,
        maximum: usize,
        item: &'m mut [u8],
    ) -> Result<ObjectName<'m>, CallerLcbError>
    where
        'a: 'm,
    {
        let parts = [
            self.node.as_bytes(),
            b"$LG$",
            self.name.as_bytes(),
            b"$",
            attribute.name().as_bytes(),
        ];
        let length = parts.iter().map(|p| p.len()).sum::<usize>();
        if self.domain.len() > maximum || length > maximum || length > item.len() {
            return Err(CallerLcbError::Reference);
        }
        let mut at = 0;
        for part in parts {
            item[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        Ok(ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: &item[..length],
        })
    }
}
/// Immutable intended configuration. Empty references can explicitly detach; enabling needs both.
#[derive(Clone, Copy, Debug)]
pub struct CallerLcbConfig<'a> {
    /// Exact intended DatSet, at most 129 printable ASCII bytes.
    pub data_set: &'a str,
    /// Exact intended LogRef, at most 129 printable ASCII bytes.
    pub log_reference: &'a str,
    /// Checked shared six-bit TrgOps profile.
    pub triggers: TriggerOptions,
    /// Exact u32 IntgPd, including disabled zero.
    pub period: u32,
}
impl CallerLcbConfig<'_> {
    /// Validate every immutable intended text before an association can be mutated.
    /// # Errors
    /// Oversized/non-printable text.
    pub fn validate(self) -> Result<(), CallerLcbError> {
        if [self.data_set, self.log_reference]
            .into_iter()
            .any(|s| s.len() > 129 || !s.bytes().all(|b| (0x20..=0x7e).contains(&b)))
        {
            Err(CallerLcbError::Value)
        } else {
            Ok(())
        }
    }
}
/// Local mapping/shape/source/outcome refusal; peer access codes remain exact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerLcbError {
    /// Explicit profile is invalid.
    Profile,
    /// Invalid/oversized reference or complete item buffer.
    Reference,
    /// Wrong scalar Data alternative.
    Type,
    /// Invalid text/bit/integer/time/ID width or value.
    Value,
    /// Readonly metadata supplied as a write.
    ReadOnly,
    /// Busy/stale phase, original ID or acknowledgement.
    State,
    /// Fixed whole-workflow deadline expired.
    Deadline,
    /// Continuous original association/model evidence was lost.
    Source,
    /// Original association or transport stopped; admitted mutations stay uncertain.
    Transport,
    /// Caller monotonic clock regressed.
    Clock,
    /// Explicit local cancellation; no remote rollback is inferred.
    Cancelled,
    /// Malformed/wrong-ID/service/count acknowledgement; no original ID is retired.
    Response,
    /// Exact definitive core-field or indexed configuration access refusal.
    Access {
        /// Exact mapped attribute refused by the peer.
        attribute: CallerLcbAttribute,
        /// Exact signed DataAccessError.
        code: i64,
    },
    /// Configuration cannot begin while observed enabled.
    Enabled,
    /// Observed readback differs from the intended state.
    Mismatch,
    /// Correlated MMS Error/Reject; exact original negative remains available at the binding.
    Negative,
}
impl fmt::Display for CallerLcbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "caller LCB: {self:?}")
    }
}
impl Error for CallerLcbError {}
/// Borrowed checked scalar; no strings, opaque IDs or times borrow beyond their original DATA.
#[derive(Clone, Copy, Debug)]
pub struct CallerLcbValue<'a> {
    attribute: CallerLcbAttribute,
    data: BorrowedData<'a>,
}
impl<'a> CallerLcbValue<'a> {
    /// Validate the explicit attribute and selected profile without guessing conversions.
    /// # Errors
    /// Wrong Data alternative, reserved bits, width/text or milliseconds-of-day limit.
    pub fn read(
        attribute: CallerLcbAttribute,
        data: BorrowedData<'a>,
        profile: CallerLcbProfile,
    ) -> Result<Self, CallerLcbError> {
        use CallerLcbAttribute as A;
        profile.validate()?;
        match (attribute, data) {
            (A::Enabled, BorrowedData::Boolean(_)) => {}
            (A::DataSet | A::LogReference, BorrowedData::VisibleString(bytes)) => {
                if bytes.len() > 129 || !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
                    return Err(CallerLcbError::Value);
                }
            }
            (A::Triggers, BorrowedData::BitString(bits)) => {
                if bits.unused_bits != 2
                    || bits.bytes.len() != 1
                    || TriggerOptions::from_wire(bits.bytes[0]).is_err()
                {
                    return Err(CallerLcbError::Value);
                }
            }
            (A::Period, BorrowedData::Unsigned(value)) => {
                u32::try_from(value).map_err(|_| CallerLcbError::Value)?;
            }
            (A::OldEntry | A::NewEntry, BorrowedData::OctetString(bytes)) => {
                if bytes.len() > profile.maximum_entry_id {
                    return Err(CallerLcbError::Value);
                }
            }
            (A::OldTime | A::NewTime, BorrowedData::BinaryTime(bytes)) => {
                if bytes.len() != profile.time_octets
                    || crate::iec_values::MmsBinaryTime::from_octets(bytes).is_err()
                {
                    return Err(CallerLcbError::Value);
                }
            }
            _ => return Err(CallerLcbError::Type),
        }
        Ok(Self { attribute, data })
    }
    /// Validate a writable field; metadata never becomes a configuration command.
    /// # Errors
    /// Readonly attribute or the same typed read admission errors.
    pub fn write(
        attribute: CallerLcbAttribute,
        data: BorrowedData<'a>,
        profile: CallerLcbProfile,
    ) -> Result<Self, CallerLcbError> {
        if !CORE_FIELDS.contains(&attribute) {
            return Err(CallerLcbError::ReadOnly);
        }
        Self::read(attribute, data, profile)
    }
    /// Exact typed attribute.
    pub const fn attribute(self) -> CallerLcbAttribute {
        self.attribute
    }
    /// Original checked MMS Data representation.
    pub const fn data(self) -> BorrowedData<'a> {
        self.data
    }
}
pub(super) const CORE_FIELDS: [CallerLcbAttribute; 5] = [
    CallerLcbAttribute::Enabled,
    CallerLcbAttribute::DataSet,
    CallerLcbAttribute::LogReference,
    CallerLcbAttribute::Triggers,
    CallerLcbAttribute::Period,
];
/// Explicit Read order used by both native and Rust session bindings.
pub const LCB_FIELDS: [CallerLcbAttribute; 9] = [
    CallerLcbAttribute::Enabled,
    CallerLcbAttribute::DataSet,
    CallerLcbAttribute::LogReference,
    CallerLcbAttribute::Triggers,
    CallerLcbAttribute::Period,
    CallerLcbAttribute::OldEntry,
    CallerLcbAttribute::NewEntry,
    CallerLcbAttribute::OldTime,
    CallerLcbAttribute::NewTime,
];
/// One requested field; an unavailable optional field is never fabricated as an empty value.
#[derive(Clone, Copy, Debug)]
pub enum CallerLcbField<'a> {
    /// Checked observed scalar.
    Value(CallerLcbValue<'a>),
    /// Exact peer DataAccessError.
    Access(i64),
    /// Exact optional code selected by the caller's unsupported profile.
    Unsupported(i64),
    /// Optional metadata was not requested.
    NotRequested,
}
/// A fully typed original Read response, borrowing its retained DATA until the next client turn.
#[derive(Clone, Copy, Debug)]
pub struct CallerLcbObservations<'a> {
    values: BorrowedAccessResults<'a>,
    profile: CallerLcbProfile,
}
impl<'a> CallerLcbObservations<'a> {
    /// Validate every requested result before publishing any typed field.
    /// # Errors
    /// Count/profile/type/value failure, including a malformed late optional scalar.
    pub fn new(
        values: BorrowedAccessResults<'a>,
        profile: CallerLcbProfile,
    ) -> Result<Self, CallerLcbError> {
        profile.validate()?;
        if values.len() != profile.field_count() {
            return Err(CallerLcbError::Response);
        }
        for (attribute, value) in LCB_FIELDS.into_iter().zip(values.iter()) {
            if let BorrowedAccessResult::Success(data) = value {
                CallerLcbValue::read(attribute, data, profile)?;
            }
        }
        Ok(Self { values, profile })
    }
    /// Access one original typed outcome. Opaque IDs/times prove no identity or continuity.
    #[allow(
        clippy::missing_panics_doc,
        reason = "Exhaustive private field-order invariant"
    )]
    pub fn field(self, attribute: CallerLcbAttribute) -> CallerLcbField<'a> {
        let index = LCB_FIELDS
            .iter()
            .position(|&a| a == attribute)
            .expect("complete LCB attribute set");
        match self.values.iter().nth(index) {
            None => CallerLcbField::NotRequested,
            Some(BorrowedAccessResult::Failure(code))
                if index >= 5 && self.profile.optional_unsupported == Some(code) =>
            {
                CallerLcbField::Unsupported(code)
            }
            Some(BorrowedAccessResult::Failure(code)) => CallerLcbField::Access(code),
            Some(BorrowedAccessResult::Success(data)) => {
                CallerLcbField::Value(CallerLcbValue { attribute, data })
            }
        }
    }
}
