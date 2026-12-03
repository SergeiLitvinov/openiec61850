//! Shared RCB attribute/bit profiles and caller-memory RP/BR access.
//! Uses the existing provisional owned profile; no implicit reservation/reconnect or I/O.
use super::report::ReportClass;
use crate::variable_access::ObjectName;
use core::{error::Error, fmt};

mod lifecycle;
mod metadata;
pub use metadata::{
    CallerRcbMetadataAck, CallerRcbMetadataCapture, CallerRcbMetadataError,
    CallerRcbMetadataLimits, CallerRcbMetadataPhase, CallerRcbReportMetadata,
    rcb_metadata_data_set,
};
mod plan;
#[cfg(feature = "alloc")]
pub(crate) use plan::validate_rcb_configuration_legacy;
pub use plan::{
    planned_rcb_attribute, planned_rcb_value, validate_rcb_ack, validate_rcb_configuration,
};
mod subscription;
pub use lifecycle::{CallerRcbLifecycle, CallerRcbPolicy};
pub use subscription::{
    CallerBrcbAttachError, CallerBrcbConfig, CallerBrcbError, CallerBrcbPhase, CallerBrcbStart,
    CallerBrcbSubscription, CallerRcbAttachError, CallerRcbLifecycleError, CallerRcbPhase,
    CallerRcbRecovery, CallerRcbReportStream, CallerRcbSubscription, CallerUrcbAttachError,
    CallerUrcbConfig, CallerUrcbError, CallerUrcbPhase, CallerUrcbSubscription,
};
mod types;
mod values;
pub use types::{BrcbAttribute, RcbError, ReportOptions, TriggerOptions, UrcbAttribute};
pub use values::CallerRcbValue;

/// Class-specific attribute; buffered common Resv/SqNum are explicitly rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRcbAttribute {
    /// URCB RP mapping.
    Unbuffered(UrcbAttribute),
    /// BRCB BR mapping.
    Buffered(BrcbAttribute),
}
/// Caller RCB mapping/value admission failure before queuing a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerRcbError {
    /// Invalid/oversized reference component or insufficient complete item workspace.
    InvalidReference,
    /// Attribute class does not match the configured RP/BR address.
    WrongClass,
    /// Observation-only field used as a write.
    ReadOnly,
    /// Wrong MMS Data alternative.
    TypeMismatch,
    /// Numeric/text/bit width, reserved bits or unsupported common buffered field.
    InvalidValue,
}
impl fmt::Display for CallerRcbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "caller RCB: {self:?}")
    }
}
impl Error for CallerRcbError {}
impl CallerRcbAttribute {
    /// Configured sequence-width class.
    pub const fn class(self) -> ReportClass {
        match self {
            Self::Unbuffered(_) => ReportClass::Unbuffered,
            Self::Buffered(_) => ReportClass::Buffered,
        }
    }
    /// Canonical mapped attribute suffix.
    /// # Errors
    /// Buffered Common Resv/SqNum require their proper class-specific alternatives.
    pub fn name(self) -> Result<&'static str, CallerRcbError> {
        match self {
            Self::Unbuffered(attribute) => Ok(attribute.name()),
            Self::Buffered(attribute) => attribute.name().map_err(|_| CallerRcbError::InvalidValue),
        }
    }
    fn writable(self) -> bool {
        !matches!(
            self,
            Self::Unbuffered(UrcbAttribute::ConfigurationRevision | UrcbAttribute::SequenceNumber)
                | Self::Buffered(
                    BrcbAttribute::Common(UrcbAttribute::ConfigurationRevision)
                        | BrcbAttribute::SequenceNumber
                        | BrcbAttribute::TimeOfEntry
                        | BrcbAttribute::Owner
                )
        )
    }
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && (value.as_bytes()[0].is_ascii_alphabetic() || value.as_bytes()[0] == b'_')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
/// Borrowed explicit MMS-domain/LN/RCB components; same conservative grammar as owned APIs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerRcbReference<'a> {
    domain: &'a str,
    logical_node: &'a str,
    name: &'a str,
    class: ReportClass,
}
impl<'a> CallerRcbReference<'a> {
    /// Validate ASCII identifiers (letter/underscore start, letters/digits/underscore).
    /// Components and common mapped items use the existing 64-byte subset.
    /// # Errors
    /// Invalid/oversized components or common item suffix headroom.
    pub fn new(
        domain: &'a str,
        logical_node: &'a str,
        name: &'a str,
        class: ReportClass,
    ) -> Result<Self, CallerRcbError> {
        if ![domain, logical_node, name].into_iter().all(identifier)
            || logical_node.len() + name.len() + 12 > 64
        {
            return Err(CallerRcbError::InvalidReference);
        }
        Ok(Self {
            domain,
            logical_node,
            name,
            class,
        })
    }
    /// Explicit class, never inferred from a peer number.
    pub const fn class(self) -> ReportClass {
        self.class
    }
    /// Exact MMS domain.
    pub const fn domain(self) -> &'a str {
        self.domain
    }
    /// Map the whole original RP/BR control name into caller memory.
    /// # Errors
    /// Identifier or complete output capacity is insufficient; no bytes are changed.
    pub fn control_into<'memory>(
        self,
        max_identifier: usize,
        item: &'memory mut [u8],
    ) -> Result<ObjectName<'memory>, CallerRcbError>
    where
        'a: 'memory,
    {
        let required = self.logical_node.len() + self.name.len() + 4;
        if self.domain.len() > max_identifier || required > max_identifier || required > item.len()
        {
            return Err(CallerRcbError::InvalidReference);
        }
        let fc = match self.class {
            ReportClass::Unbuffered => b"RP",
            ReportClass::Buffered => b"BR",
        };
        let mut offset = 0;
        for part in [
            self.logical_node.as_bytes(),
            b"$",
            fc,
            b"$",
            self.name.as_bytes(),
        ] {
            item[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        Ok(ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: &item[..required],
        })
    }
    /// Map one complete attribute into caller workspace after all checks, without partial writes.
    /// # Errors
    /// Wrong class/unsupported attribute, identifier bound or insufficient complete storage.
    pub fn attribute_into<'memory>(
        self,
        attribute: CallerRcbAttribute,
        max_identifier: usize,
        item: &'memory mut [u8],
    ) -> Result<ObjectName<'memory>, CallerRcbError>
    where
        'a: 'memory,
    {
        if attribute.class() != self.class {
            return Err(CallerRcbError::WrongClass);
        }
        let suffix = attribute.name()?.as_bytes();
        let required = self.logical_node.len() + self.name.len() + suffix.len() + 5;
        if self.domain.len() > max_identifier || required > max_identifier || required > item.len()
        {
            return Err(CallerRcbError::InvalidReference);
        }
        let fc = match self.class {
            ReportClass::Unbuffered => b"RP",
            ReportClass::Buffered => b"BR",
        };
        let mut offset = 0;
        for part in [
            self.logical_node.as_bytes(),
            b"$",
            fc,
            b"$",
            self.name.as_bytes(),
            b"$",
            suffix,
        ] {
            item[offset..offset + part.len()].copy_from_slice(part);
            offset += part.len();
        }
        Ok(ObjectName::DomainSpecific {
            domain_id: self.domain.as_bytes(),
            item_id: &item[..required],
        })
    }
}
