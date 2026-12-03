//! Borrowed scalar attribute admission without allocation.
use super::{
    BrcbAttribute, CallerRcbAttribute, CallerRcbError, ReportOptions, TriggerOptions, UrcbAttribute,
};
use crate::data::BorrowedData;

/// Validated borrowed scalar RCB value; attribute determines destination and class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerRcbValue<'a> {
    attribute: CallerRcbAttribute,
    data: BorrowedData<'a>,
}
impl<'a> CallerRcbValue<'a> {
    /// Check one successful Read value against its requested attribute.
    /// # Errors
    /// Unsupported field, wrong MMS alternative, widths, reserved bits or text profile.
    pub fn read(
        attribute: CallerRcbAttribute,
        data: BorrowedData<'a>,
    ) -> Result<Self, CallerRcbError> {
        attribute.name()?;
        let common = match attribute {
            CallerRcbAttribute::Unbuffered(attribute)
            | CallerRcbAttribute::Buffered(BrcbAttribute::Common(attribute)) => Some(attribute),
            CallerRcbAttribute::Buffered(_) => None,
        };
        if let Some(attribute) = common {
            validate_common(attribute, data)?;
        } else {
            let valid = match (attribute, data) {
                (
                    CallerRcbAttribute::Buffered(BrcbAttribute::SequenceNumber),
                    BorrowedData::Unsigned(value),
                ) => u16::try_from(value).is_ok(),
                (
                    CallerRcbAttribute::Buffered(BrcbAttribute::EntryId),
                    BorrowedData::OctetString(value),
                ) => value.len() == 8,
                (
                    CallerRcbAttribute::Buffered(BrcbAttribute::TimeOfEntry),
                    BorrowedData::BinaryTime(value),
                ) => value.len() == 6,
                (
                    CallerRcbAttribute::Buffered(BrcbAttribute::PurgeBuffer),
                    BorrowedData::Boolean(_),
                ) => true,
                (
                    CallerRcbAttribute::Buffered(BrcbAttribute::ReservationTime),
                    BorrowedData::Integer(value),
                ) => (-1..=32767).contains(&value),
                (
                    CallerRcbAttribute::Buffered(BrcbAttribute::Owner),
                    BorrowedData::OctetString(value),
                ) => value.len() <= 64,
                _ => return Err(CallerRcbError::TypeMismatch),
            };
            if !valid {
                return Err(CallerRcbError::InvalidValue);
            }
        }
        Ok(Self { attribute, data })
    }
    /// Validate writability and value before mutation admission; no implicit GI/purge/enable.
    /// # Errors
    /// Read-only/unsupported field or invalid scalar value.
    pub fn write(
        attribute: CallerRcbAttribute,
        data: BorrowedData<'a>,
    ) -> Result<Self, CallerRcbError> {
        let value = Self::read(attribute, data)?;
        value.as_write()?;
        Ok(value)
    }
    /// Exact requested attribute.
    pub const fn attribute(self) -> CallerRcbAttribute {
        self.attribute
    }
    /// Borrowed validated MMS value; retain/copy before polling overwrites receive storage.
    pub const fn data(self) -> BorrowedData<'a> {
        self.data
    }
    pub(crate) fn as_write(self) -> Result<BorrowedData<'a>, CallerRcbError> {
        if !self.attribute.writable() {
            return Err(CallerRcbError::ReadOnly);
        }
        Ok(self.data)
    }
}
fn validate_common(attribute: UrcbAttribute, data: BorrowedData<'_>) -> Result<(), CallerRcbError> {
    use UrcbAttribute as A;
    let valid = match (attribute, data) {
        (A::ReportId | A::DataSet, BorrowedData::VisibleString(value)) => {
            value.len() <= 129 && value.iter().all(|byte| (0x20..=0x7e).contains(byte))
        }
        (A::ReportEnabled | A::Reserved | A::GeneralInterrogation, BorrowedData::Boolean(_)) => {
            true
        }
        (
            A::ConfigurationRevision | A::BufferTime | A::IntegrityPeriod,
            BorrowedData::Unsigned(value),
        ) => u32::try_from(value).is_ok(),
        (A::SequenceNumber, BorrowedData::Unsigned(value)) => u8::try_from(value).is_ok(),
        (A::OptionalFields, BorrowedData::BitString(value)) => {
            value.unused_bits == 6
                && value.bytes.len() == 2
                && ReportOptions::from_wire([value.bytes[0], value.bytes[1]]).is_ok()
        }
        (A::TriggerOptions, BorrowedData::BitString(value)) => {
            value.unused_bits == 2
                && value.bytes.len() == 1
                && TriggerOptions::from_wire(value.bytes[0]).is_ok()
        }
        _ => return Err(CallerRcbError::TypeMismatch),
    };
    if valid {
        Ok(())
    } else {
        Err(CallerRcbError::InvalidValue)
    }
}
