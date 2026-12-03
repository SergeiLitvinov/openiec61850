//! Bounded individual unbuffered report-control attribute access.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 and IEC 61850-8-1:2011+A1:2020,
//! Edition 2.1; ISO 9506-2:2003, Edition 2. Verification: PROVISIONAL.
//! This subset uses explicit MMS-domain/LN/RCB components and the RP mapping.
//! It does not manage reservations, subscriptions, report interpretation or reconnection.

use super::{MmsClient, MmsClientError, MmsClientEvent, Operation};
use crate::BitString;
pub use crate::caller_ied::rcb::{RcbError, ReportOptions, TriggerOptions, UrcbAttribute};
use crate::data::{Data, DataLimits};
use crate::runner::{OwnedData, ReadResult};
use crate::variable_access::{
    ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest,
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use openiec61850_platform::ByteStream;

/// Validated owned unbuffered report-control address; no implicit RP/BR conversion.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UrcbReference {
    domain: String,
    item: String,
}
impl UrcbReference {
    /// Exact MMS domain of this validated address.
    pub fn domain(&self) -> &str {
        &self.domain
    }
    /// Exact MMS RCB item (without an attribute suffix), including any indexed instance.
    pub fn item_name(&self) -> &str {
        &self.item
    }
    /// Construct from MMS domain, logical-node name and report-control instance name.
    /// Components contain ASCII letters, digits or underscore, starting with a letter
    /// or underscore. Domain and complete attribute item identifiers are limited to 64 octets.
    /// These are limits of this client subset, not a complete IEC reference grammar.
    ///
    /// # Errors
    /// Returns `InvalidReference` before allocation for invalid or oversized components.
    pub fn new(domain: &str, logical_node: &str, name: &str) -> Result<Self, RcbError> {
        fn identifier(s: &str) -> bool {
            !s.is_empty()
                && s.len() <= 64
                && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }
        if ![domain, logical_node, name].into_iter().all(identifier)
            || logical_node.len() + name.len() + 4 + 8 > 64
        {
            return Err(RcbError::InvalidReference);
        }
        Ok(Self {
            domain: domain.into(),
            item: format!("{logical_node}$RP${name}"),
        })
    }
    fn item(&self, attribute: UrcbAttribute) -> String {
        format!("{}${}", self.item, attribute.name())
    }
    pub(crate) fn caller_reference(
        &self,
    ) -> Result<
        crate::caller_ied::rcb::CallerRcbReference<'_>,
        crate::caller_ied::rcb::CallerRcbError,
    > {
        let (node, name) = self
            .item
            .split_once("$RP$")
            .ok_or(crate::caller_ied::rcb::CallerRcbError::InvalidReference)?;
        crate::caller_ied::rcb::CallerRcbReference::new(
            &self.domain,
            node,
            name,
            crate::caller_ied::report::ReportClass::Unbuffered,
        )
    }
}

/// Owned typed attribute value. The variant also selects the attribute for a write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UrcbValue {
    /// Report identity, at most 129 printable ASCII octets; empty is retained.
    ReportId(String),
    /// Reporting enabled.
    ReportEnabled(bool),
    /// Reservation state.
    Reserved(bool),
    /// Data-set wire reference, at most 129 printable ASCII octets; empty is retained.
    DataSet(String),
    /// Read-only configuration revision.
    ConfigurationRevision(u32),
    /// Report optional-field bits.
    OptionalFields(ReportOptions),
    /// Buffer time in milliseconds.
    BufferTime(u32),
    /// Read-only URCB sequence number.
    SequenceNumber(u8),
    /// Trigger bits.
    TriggerOptions(TriggerOptions),
    /// Integrity period in milliseconds.
    IntegrityPeriod(u32),
    /// General interrogation command.
    GeneralInterrogation(bool),
}
impl UrcbValue {
    /// Validate an owned MMS value against an explicit common RCB attribute.
    /// # Errors
    /// Wrong alternative, invalid width, text or reserved bits.
    pub fn from_data(attribute: UrcbAttribute, data: OwnedData) -> Result<Self, RcbError> {
        decode(attribute, data)
    }
    /// Return a detached MMS representation, including read-only observed attributes.
    pub fn to_data(&self) -> OwnedData {
        match self {
            Self::ReportId(v) | Self::DataSet(v) => OwnedData::VisibleString(v.as_bytes().to_vec()),
            Self::ReportEnabled(v) | Self::Reserved(v) | Self::GeneralInterrogation(v) => {
                OwnedData::Boolean(*v)
            }
            Self::ConfigurationRevision(v) | Self::BufferTime(v) | Self::IntegrityPeriod(v) => {
                OwnedData::Unsigned(u64::from(*v))
            }
            Self::SequenceNumber(v) => OwnedData::Unsigned(u64::from(*v)),
            Self::OptionalFields(v) => OwnedData::BitString {
                unused_bits: 6,
                bytes: v.wire_bytes().to_vec(),
            },
            Self::TriggerOptions(v) => OwnedData::BitString {
                unused_bits: 2,
                bytes: vec![v.wire_byte()],
            },
        }
    }

    /// Attribute represented by this value.
    #[must_use]
    pub const fn attribute(&self) -> UrcbAttribute {
        match self {
            Self::ReportId(_) => UrcbAttribute::ReportId,
            Self::ReportEnabled(_) => UrcbAttribute::ReportEnabled,
            Self::Reserved(_) => UrcbAttribute::Reserved,
            Self::DataSet(_) => UrcbAttribute::DataSet,
            Self::ConfigurationRevision(_) => UrcbAttribute::ConfigurationRevision,
            Self::OptionalFields(_) => UrcbAttribute::OptionalFields,
            Self::BufferTime(_) => UrcbAttribute::BufferTime,
            Self::SequenceNumber(_) => UrcbAttribute::SequenceNumber,
            Self::TriggerOptions(_) => UrcbAttribute::TriggerOptions,
            Self::IntegrityPeriod(_) => UrcbAttribute::IntegrityPeriod,
            Self::GeneralInterrogation(_) => UrcbAttribute::GeneralInterrogation,
        }
    }
    pub(crate) fn as_write(&self) -> Result<Data<'_>, RcbError> {
        Ok(match self {
            Self::ConfigurationRevision(_) | Self::SequenceNumber(_) => {
                return Err(RcbError::ReadOnly(self.attribute()));
            }
            Self::ReportId(s) | Self::DataSet(s) => {
                validate_string(s.as_bytes(), self.attribute())?;
                Data::VisibleString(s.as_bytes())
            }
            Self::ReportEnabled(v) | Self::Reserved(v) | Self::GeneralInterrogation(v) => {
                Data::Boolean(*v)
            }
            Self::OptionalFields(v) => Data::BitString(BitString {
                unused_bits: 6,
                bytes: &v.0,
            }),
            Self::TriggerOptions(v) => Data::BitString(BitString {
                unused_bits: 2,
                bytes: core::slice::from_ref(&v.0),
            }),
            Self::BufferTime(v) | Self::IntegrityPeriod(v) => Data::Unsigned(u64::from(*v)),
        })
    }
}
fn validate_string(bytes: &[u8], attribute: UrcbAttribute) -> Result<(), RcbError> {
    if bytes.len() > 129 || !bytes.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err(RcbError::InvalidValue(attribute));
    }
    Ok(())
}
pub(crate) fn decode(attribute: UrcbAttribute, data: OwnedData) -> Result<UrcbValue, RcbError> {
    use UrcbAttribute as A;
    let invalid = RcbError::InvalidValue(attribute);
    Ok(match (attribute, data) {
        (A::ReportId | A::DataSet, OwnedData::VisibleString(bytes)) => {
            validate_string(&bytes, attribute)?;
            let text = String::from_utf8(bytes).map_err(|_| invalid)?;
            if attribute == A::ReportId {
                UrcbValue::ReportId(text)
            } else {
                UrcbValue::DataSet(text)
            }
        }
        (A::ReportEnabled, OwnedData::Boolean(v)) => UrcbValue::ReportEnabled(v),
        (A::Reserved, OwnedData::Boolean(v)) => UrcbValue::Reserved(v),
        (A::GeneralInterrogation, OwnedData::Boolean(v)) => UrcbValue::GeneralInterrogation(v),
        (A::ConfigurationRevision, OwnedData::Unsigned(v)) => {
            UrcbValue::ConfigurationRevision(v.try_into().map_err(|_| invalid)?)
        }
        (A::BufferTime, OwnedData::Unsigned(v)) => {
            UrcbValue::BufferTime(v.try_into().map_err(|_| invalid)?)
        }
        (A::IntegrityPeriod, OwnedData::Unsigned(v)) => {
            UrcbValue::IntegrityPeriod(v.try_into().map_err(|_| invalid)?)
        }
        (A::SequenceNumber, OwnedData::Unsigned(v)) => {
            UrcbValue::SequenceNumber(v.try_into().map_err(|_| invalid)?)
        }
        (A::OptionalFields, OwnedData::BitString { unused_bits, bytes }) => {
            if unused_bits != 6 {
                return Err(invalid);
            }
            UrcbValue::OptionalFields(ReportOptions::from_wire(
                bytes.try_into().map_err(|_| invalid)?,
            )?)
        }
        (A::TriggerOptions, OwnedData::BitString { unused_bits, bytes }) => {
            if unused_bits != 2 || bytes.len() != 1 {
                return Err(invalid);
            }
            UrcbValue::TriggerOptions(TriggerOptions::from_wire(bytes[0])?)
        }
        _ => return Err(RcbError::TypeMismatch(attribute)),
    })
}
// Independent of application report limits; one scalar attribute per operation.
const LIMITS: VariableAccessLimits = VariableAccessLimits {
    max_items: 1,
    max_identifier_length: 64,
    max_alternate_access_depth: 0,
    data: DataLimits {
        max_encoded_size: 256,
        max_depth: 1,
        max_values: 1,
        max_value_octets: 129,
    },
};
impl<S: ByteStream> MmsClient<S> {
    /// Queue one typed URCB attribute read, yielding `MmsClientEvent::UrcbRead`.
    /// It neither enables reports nor changes reservation state. Uses the same fixed
    /// deadline, cancellation, correlation and report interleaving as ordinary Read.
    /// # Errors
    /// Queue failures preserve the connection and next ID. Malformed responses fail closed.
    pub fn read_urcb(
        &mut self,
        reference: &UrcbReference,
        attribute: UrcbAttribute,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        let item = reference.item(attribute);
        let request = ReadRequest {
            specification_with_result: false,
            variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                domain_id: reference.domain.as_bytes(),
                item_id: item.as_bytes(),
            }]),
        };
        let id = self.available_id()?;
        self.active()?
            .runner_mut()
            .queue_read(id, deadline, &request, LIMITS)
            .map_err(MmsClientError::Protocol)?;
        Ok(self.register(id, deadline, Operation::UrcbRead(attribute)))
    }
    /// Queue one validated URCB attribute write, yielding the ordinary `Write` event.
    /// Peer per-item failures are preserved. No automatic enable/disable, reservation,
    /// rollback or retry occurs. Multiple writes are separate, non-atomic operations.
    /// GI acknowledgement does not promise a report; peer support/ownership remains authoritative.
    /// # Errors
    /// Local read-only/string validation, state, encoding and queue failures preserve the next ID.
    pub fn write_urcb(
        &mut self,
        reference: &UrcbReference,
        value: &UrcbValue,
        deadline: u64,
    ) -> Result<u32, MmsClientError<S::Error>> {
        self.available_id()?;
        self.active()?;
        let data = value.as_write().map_err(MmsClientError::ReportControl)?;
        let item = reference.item(value.attribute());
        self.write(
            &WriteRequest {
                variables: VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
                    domain_id: reference.domain.as_bytes(),
                    item_id: item.as_bytes(),
                }]),
                values: vec![data],
            },
            LIMITS,
            deadline,
        )
    }
}
pub(super) fn accept<S: ByteStream>(
    connection: &mut crate::connection::MmsConnection<S>,
    invoke_id: u32,
    attribute: UrcbAttribute,
    data: &[u8],
    now: u64,
) -> Result<MmsClientEvent, MmsClientError<S::Error>> {
    let mut results = connection
        .runner_mut()
        .accept_read_response(data, now, LIMITS)
        .map_err(MmsClientError::Protocol)?;
    super::check_count(1, results.len())?;
    let result = match results.pop().expect("checked count") {
        ReadResult::Failure(code) => Err(code),
        ReadResult::Success(value) => {
            Ok(decode(attribute, value).map_err(MmsClientError::ReportControl)?)
        }
    };
    Ok(MmsClientEvent::UrcbRead {
        invoke_id,
        attribute,
        result,
    })
}
