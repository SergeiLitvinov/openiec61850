//! Report Control Block ownership and provisional MMS Data attribute mapping.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::string::String;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_mms::BitString;
use openiec61850_mms::data::{Data, DataError, decode_data, encode_data};

use crate::reporting::{InclusionReason, Report, ReportClass, ReportEngine, ReportError};

pub use openiec61850_mms::server::control::AssociationId;

/// Supported provisional report-control attributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RcbAttribute {
    /// `RptID`.
    ReportId,
    /// `RptEna`.
    ReportEnabled,
    /// `Resv` ownership state.
    Reserved,
    /// `DatSet`.
    DataSet,
    /// `ConfRev`.
    ConfigurationRevision,
    /// `BufTm`.
    BufferTime,
    /// `SqNum`.
    SequenceNumber,
    /// `TrgOps`.
    TriggerOptions,
    /// `IntgPd`.
    IntegrityPeriod,
    /// `GI` command.
    GeneralInterrogation,
    /// `PurgeBuf` command.
    PurgeBuffer,
    /// `BufOvfl`.
    BufferOverflow,
}

/// Report Control Block access or mapping failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RcbError {
    /// Another association owns the control block.
    OwnedByAnotherAssociation,
    /// The operation requires ownership by this association.
    NotOwner,
    /// Reservation cannot be released while reporting is enabled.
    Enabled,
    /// The attribute cannot be written.
    ReadOnly(RcbAttribute),
    /// The MMS Data alternative is correct but its RCB value is invalid.
    InvalidValue(RcbAttribute),
    /// MMS Data has the wrong alternative for the attribute.
    TypeMismatch(RcbAttribute),
    /// The command is unsupported by this report class.
    UnsupportedForClass(RcbAttribute),
    /// MMS Data encoding or decoding failed.
    Data(DataError),
    /// Reporting state or resource operation failed.
    Report(ReportError),
}

impl fmt::Display for RcbError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OwnedByAnotherAssociation => {
                formatter.write_str("report control block is owned by another association")
            }
            Self::NotOwner => formatter.write_str("association does not own report control block"),
            Self::Enabled => formatter.write_str("report control block is enabled"),
            Self::ReadOnly(attribute) => {
                write!(formatter, "RCB attribute {attribute:?} is read-only")
            }
            Self::InvalidValue(attribute) => {
                write!(formatter, "invalid value for RCB attribute {attribute:?}")
            }
            Self::TypeMismatch(attribute) => {
                write!(
                    formatter,
                    "wrong MMS Data type for RCB attribute {attribute:?}"
                )
            }
            Self::UnsupportedForClass(attribute) => {
                write!(
                    formatter,
                    "RCB attribute {attribute:?} is unsupported for this class"
                )
            }
            Self::Data(error) => error.fmt(formatter),
            Self::Report(error) => error.fmt(formatter),
        }
    }
}

impl Error for RcbError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            Self::Report(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DataError> for RcbError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

impl From<ReportError> for RcbError {
    fn from(error: ReportError) -> Self {
        Self::Report(error)
    }
}

/// One report-control instance shared by server associations.
#[derive(Clone, Debug)]
pub struct ReportControlBlock {
    engine: ReportEngine,
    owner: Option<AssociationId>,
}

impl ReportControlBlock {
    pub(crate) fn prepare_poll(
        &self,
        now: u64,
        maximum: usize,
    ) -> Result<crate::reporting::PreparedPoll, RcbError> {
        Ok(self.engine.prepare_poll(now, maximum)?)
    }
    pub(crate) fn stage_prepared(&mut self, plan: crate::reporting::PreparedPoll) {
        self.engine.stage_prepared(plan);
    }
    pub(crate) fn admit_prepared(&mut self) {
        self.engine.admit_prepared();
    }
    /// Wraps a reporting engine with association ownership and MMS attribute access.
    pub const fn new(engine: ReportEngine) -> Self {
        Self {
            engine,
            owner: None,
        }
    }

    /// Returns the association currently owning the control block.
    #[must_use]
    pub const fn owner(&self) -> Option<AssociationId> {
        self.owner
    }

    /// Returns the reporting engine for recording values and polling reports.
    #[must_use]
    pub const fn engine(&self) -> &ReportEngine {
        &self.engine
    }

    /// Records one typed data-set member update without exposing RCB lifecycle mutation.
    ///
    /// # Errors
    ///
    /// Returns [`RcbError`] for invalid data, member, trigger, time, or queue limits.
    pub fn record_data(
        &mut self,
        member_index: usize,
        value: &Data<'_>,
        reason: InclusionReason,
        now: u64,
    ) -> Result<(), RcbError> {
        self.engine.record_data(member_index, value, reason, now)?;
        Ok(())
    }

    /// Seed a current member without an inclusion event, including disabled trigger profiles.
    /// # Errors
    /// Invalid member or bounded MMS encoding.
    pub fn set_current_encoded(&mut self, member: usize, encoded: &[u8]) -> Result<(), RcbError> {
        self.engine.set_current_encoded(member, encoded)?;
        Ok(())
    }

    /// Returns the next due report segment without exposing RCB lifecycle mutation.
    ///
    /// # Errors
    ///
    /// Returns [`RcbError`] for integrity scheduling or queue failures.
    pub fn poll(&mut self, now: u64) -> Result<Option<Report>, RcbError> {
        Ok(self.engine.poll(now)?)
    }

    /// Emit under an application entry cap while retaining the configured engine limits.
    /// # Errors
    /// Invalid cap, scheduling or queue failures.
    pub fn poll_with_entry_limit(
        &mut self,
        now: u64,
        maximum: usize,
    ) -> Result<Option<Report>, RcbError> {
        Ok(self.engine.poll_with_entry_limit(now, maximum)?)
    }

    /// Reserves the control block for an association.
    ///
    /// # Errors
    ///
    /// Returns [`RcbError::OwnedByAnotherAssociation`] when already owned by another association.
    pub fn reserve(&mut self, association: AssociationId) -> Result<(), RcbError> {
        match self.owner {
            None => {
                self.owner = Some(association);
                Ok(())
            }
            Some(owner) if owner == association => Ok(()),
            Some(_) => Err(RcbError::OwnedByAnotherAssociation),
        }
    }

    /// Releases a reservation while reporting is disabled.
    ///
    /// # Errors
    ///
    /// Returns [`RcbError`] when the caller is not owner or reporting remains enabled.
    pub fn release(&mut self, association: AssociationId) -> Result<(), RcbError> {
        self.require_owner(association)?;
        if self.engine.is_enabled() {
            return Err(RcbError::Enabled);
        }
        self.owner = None;
        Ok(())
    }

    /// Handles association loss, disabling reports while preserving buffered entries.
    pub fn disconnect(&mut self, association: AssociationId) {
        if self.owner == Some(association) {
            self.engine.disable();
            self.owner = None;
        }
    }

    /// Encodes a readable RCB attribute as one complete MMS Data value.
    ///
    /// # Errors
    ///
    /// Returns [`RcbError`] if the configured strings cannot be encoded as MMS VisibleString.
    pub fn read_attribute(
        &self,
        attribute: RcbAttribute,
        output: &mut Vec<u8>,
    ) -> Result<(), RcbError> {
        let config = self.engine.config();
        let integrity_period = config.integrity_period.unwrap_or(0);
        let trigger_octet = [config.triggers.encoded_bits()];
        let value = match attribute {
            RcbAttribute::ReportId => Data::VisibleString(config.report_id.as_bytes()),
            RcbAttribute::ReportEnabled => Data::Boolean(self.engine.is_enabled()),
            RcbAttribute::Reserved => Data::Boolean(self.owner.is_some()),
            RcbAttribute::DataSet => Data::VisibleString(config.data_set.as_bytes()),
            RcbAttribute::ConfigurationRevision => {
                Data::Unsigned(u64::from(config.configuration_revision))
            }
            RcbAttribute::BufferTime => Data::Unsigned(config.buffer_time),
            RcbAttribute::SequenceNumber => {
                Data::Unsigned(u64::from(self.engine.next_sequence_number()))
            }
            RcbAttribute::TriggerOptions => Data::BitString(BitString {
                unused_bits: 3,
                bytes: &trigger_octet,
            }),
            RcbAttribute::IntegrityPeriod => Data::Unsigned(integrity_period),
            RcbAttribute::GeneralInterrogation | RcbAttribute::PurgeBuffer => Data::Boolean(false),
            RcbAttribute::BufferOverflow => Data::Boolean(self.engine.has_buffer_overflow()),
        };
        encode_data(&value, output)?;
        Ok(())
    }

    /// Applies a writable RCB attribute encoded as one complete MMS Data value.
    ///
    /// # Errors
    ///
    /// Returns [`RcbError`] for malformed values, ownership violations, unsupported commands, or
    /// report scheduling failures. Data-set rebinding is intentionally read-only for now.
    pub fn write_attribute(
        &mut self,
        association: AssociationId,
        attribute: RcbAttribute,
        encoded_value: &[u8],
        now: u64,
    ) -> Result<(), RcbError> {
        let value = decode_data(encoded_value)?;
        match attribute {
            RcbAttribute::ReportId => {
                self.require_configurable(association)?;
                let Data::VisibleString(report_id) = value else {
                    return Err(RcbError::TypeMismatch(attribute));
                };
                let report_id = core::str::from_utf8(report_id)
                    .map_err(|_| RcbError::InvalidValue(attribute))?
                    .to_owned();
                self.engine.set_report_id(report_id)?;
                Ok(())
            }
            RcbAttribute::BufferTime => {
                self.require_configurable(association)?;
                let Data::Unsigned(buffer_time) = value else {
                    return Err(RcbError::TypeMismatch(attribute));
                };
                self.engine.set_buffer_time(buffer_time);
                Ok(())
            }
            RcbAttribute::TriggerOptions => {
                self.require_configurable(association)?;
                let Data::BitString(bits) = value else {
                    return Err(RcbError::TypeMismatch(attribute));
                };
                if bits.unused_bits != 3 || bits.bytes.len() != 1 {
                    return Err(RcbError::InvalidValue(attribute));
                }
                let triggers = crate::reporting::TriggerOptions::from_encoded_bits(bits.bytes[0])
                    .ok_or(RcbError::InvalidValue(attribute))?;
                self.engine.set_trigger_options(triggers);
                Ok(())
            }
            RcbAttribute::IntegrityPeriod => {
                self.require_configurable(association)?;
                let Data::Unsigned(integrity_period) = value else {
                    return Err(RcbError::TypeMismatch(attribute));
                };
                self.engine
                    .set_integrity_period((integrity_period != 0).then_some(integrity_period));
                Ok(())
            }
            RcbAttribute::Reserved => match value {
                Data::Boolean(true) => self.reserve(association),
                Data::Boolean(false) => self.release(association),
                _ => Err(RcbError::TypeMismatch(attribute)),
            },
            RcbAttribute::ReportEnabled => match value {
                Data::Boolean(true) => {
                    let acquired = self.owner.is_none();
                    self.reserve(association)?;
                    if self.engine.is_enabled() {
                        return Ok(());
                    }
                    match self.engine.enable(now) {
                        Ok(()) => Ok(()),
                        Err(error) => {
                            if acquired {
                                self.owner = None;
                            }
                            Err(error.into())
                        }
                    }
                }
                Data::Boolean(false) => {
                    self.require_owner(association)?;
                    self.engine.disable();
                    Ok(())
                }
                _ => Err(RcbError::TypeMismatch(attribute)),
            },
            RcbAttribute::GeneralInterrogation => match value {
                Data::Boolean(true) => {
                    self.require_owner(association)?;
                    self.engine.general_interrogation(now)?;
                    Ok(())
                }
                Data::Boolean(false) => self.require_owner(association),
                _ => Err(RcbError::TypeMismatch(attribute)),
            },
            RcbAttribute::PurgeBuffer => match value {
                Data::Boolean(true) => {
                    self.require_owner(association)?;
                    if self.engine.config().class != ReportClass::Buffered {
                        return Err(RcbError::UnsupportedForClass(attribute));
                    }
                    if self.engine.is_enabled() {
                        return Err(RcbError::Enabled);
                    }
                    self.engine.purge_pending()?;
                    Ok(())
                }
                Data::Boolean(false) => self.require_owner(association),
                _ => Err(RcbError::TypeMismatch(attribute)),
            },
            _ => Err(RcbError::ReadOnly(attribute)),
        }
    }

    fn require_owner(&self, association: AssociationId) -> Result<(), RcbError> {
        if self.owner == Some(association) {
            Ok(())
        } else {
            Err(RcbError::NotOwner)
        }
    }

    fn require_configurable(&self, association: AssociationId) -> Result<(), RcbError> {
        self.require_owner(association)?;
        if self.engine.is_enabled() {
            Err(RcbError::Enabled)
        } else {
            Ok(())
        }
    }

    pub(crate) fn bind_data_set(
        &mut self,
        association: AssociationId,
        reference: String,
        members: Vec<String>,
    ) -> Result<(), RcbError> {
        self.require_configurable(association)?;
        if self.engine.matches_data_set(&reference, &members) {
            return Ok(());
        }
        self.engine.rebind_data_set(reference, members)?;
        Ok(())
    }
    pub(crate) fn validate_data_set_write(
        &self,
        association: AssociationId,
    ) -> Result<(), RcbError> {
        self.require_configurable(association)
    }
    pub(crate) fn bind_indexed_data_set(
        &mut self,
        association: AssociationId,
        reference: String,
        members: Vec<String>,
    ) -> Result<(), RcbError> {
        self.require_configurable(association)?;
        self.engine.rebind_indexed_data_set(reference, members)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reporting::{InclusionReason, ReportConfig, ReportLimits, TriggerOptions};

    fn control(class: ReportClass) -> ReportControlBlock {
        ReportControlBlock::new(
            ReportEngine::new(
                ReportConfig {
                    report_id: "LD0/LLN0.RP.R1".into(),
                    data_set: "LD0/LLN0$DS".into(),
                    class,
                    configuration_revision: 1,
                    buffer_time: 5,
                    integrity_period: Some(100),
                    triggers: TriggerOptions::all(),
                },
                vec!["LD0/LLN0.Mod.stVal".into()],
                ReportLimits::default(),
            )
            .expect("engine"),
        )
    }

    fn boolean(value: bool) -> Vec<u8> {
        let mut encoded = Vec::new();
        encode_data(&Data::Boolean(value), &mut encoded).expect("encode boolean");
        encoded
    }

    #[test]
    fn maps_attributes_to_mms_data() {
        let control = control(ReportClass::Buffered);
        let mut encoded = Vec::new();
        control
            .read_attribute(RcbAttribute::TriggerOptions, &mut encoded)
            .expect("read triggers");
        assert_eq!(
            decode_data(&encoded),
            Ok(Data::BitString(BitString {
                unused_bits: 3,
                bytes: &[0xf8],
            }))
        );
    }
    #[test]
    fn identical_data_set_write_keeps_revision_but_requires_inactive_owner() {
        for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
            let mut control = control(class);
            let owner = AssociationId(19);
            let reference = control.engine().config().data_set.clone();
            let members = vec!["LD0/LLN0.Mod.stVal".into()];
            control.reserve(owner).unwrap();
            control
                .bind_data_set(owner, reference.clone(), members.clone())
                .unwrap();
            assert_eq!(control.engine().config().configuration_revision, 1);
            assert_eq!(
                control.bind_data_set(AssociationId(20), reference.clone(), members.clone()),
                Err(RcbError::NotOwner)
            );
            control
                .write_attribute(owner, RcbAttribute::ReportEnabled, &boolean(true), 0)
                .unwrap();
            assert_eq!(
                control.bind_data_set(owner, reference.clone(), members.clone()),
                Err(RcbError::Enabled)
            );
            control
                .write_attribute(owner, RcbAttribute::ReportEnabled, &boolean(false), 1)
                .unwrap();
            control
                .bind_data_set(owner, reference.clone(), vec!["LD0/LLN0.Mod.q".into()])
                .unwrap();
            assert_eq!(control.engine().config().configuration_revision, 2);
            control
                .bind_data_set(owner, "LD0/LLN0.Other".into(), members)
                .unwrap();
            assert_eq!(control.engine().config().configuration_revision, 3);
        }
    }
    #[test]
    fn identical_data_set_write_preserves_current_gi_values() {
        for class in [ReportClass::Unbuffered, ReportClass::Buffered] {
            let mut control = control(class);
            let owner = AssociationId(21);
            control.reserve(owner).unwrap();
            let expected = boolean(true);
            control.set_current_encoded(0, &expected).unwrap();
            control
                .bind_data_set(
                    owner,
                    control.engine().config().data_set.clone(),
                    vec!["LD0/LLN0.Mod.stVal".into()],
                )
                .unwrap();
            control
                .write_attribute(owner, RcbAttribute::ReportEnabled, &boolean(true), 0)
                .unwrap();
            control
                .write_attribute(owner, RcbAttribute::GeneralInterrogation, &boolean(true), 1)
                .unwrap();
            let report = control.poll(6).unwrap().unwrap();
            assert_eq!(report.configuration_revision, 1);
            assert_eq!(report.entries.len(), 1);
            assert_eq!(report.entries[0].encoded_value, expected);
        }
    }

    #[test]
    fn enforces_single_association_ownership() {
        let mut control = control(ReportClass::Unbuffered);
        let first = AssociationId(1);
        let second = AssociationId(2);
        control
            .write_attribute(first, RcbAttribute::ReportEnabled, &boolean(true), 0)
            .expect("enable");
        assert_eq!(control.owner(), Some(first));
        assert_eq!(
            control.write_attribute(second, RcbAttribute::ReportEnabled, &boolean(true), 0),
            Err(RcbError::OwnedByAnotherAssociation)
        );
        control.disconnect(first);
        assert!(!control.engine().is_enabled());
        assert_eq!(control.owner(), None);
    }

    #[test]
    fn general_interrogation_and_purge_follow_access_rules() {
        let mut control = control(ReportClass::Buffered);
        let owner = AssociationId(7);
        control
            .record_data(0, &Data::Integer(2), InclusionReason::DataChange, 0)
            .expect("buffer event");
        control.reserve(owner).expect("reserve");
        control
            .write_attribute(owner, RcbAttribute::PurgeBuffer, &boolean(true), 0)
            .expect("purge");
        control
            .write_attribute(owner, RcbAttribute::ReportEnabled, &boolean(true), 1)
            .expect("enable");
        control
            .write_attribute(owner, RcbAttribute::GeneralInterrogation, &boolean(true), 1)
            .expect("GI");
        assert!(control.poll(6).expect("poll").is_some());
        assert_eq!(
            control.write_attribute(owner, RcbAttribute::PurgeBuffer, &boolean(true), 7),
            Err(RcbError::Enabled)
        );
    }

    #[test]
    fn writable_configuration_requires_disabled_owner() {
        let mut control = control(ReportClass::Buffered);
        let owner = AssociationId(12);
        let other = AssociationId(13);
        control.reserve(owner).expect("reserve");
        let mut buffer_time = Vec::new();
        encode_data(&Data::Unsigned(25), &mut buffer_time).expect("encode buffer time");
        control
            .write_attribute(owner, RcbAttribute::BufferTime, &buffer_time, 0)
            .expect("write buffer time");
        assert_eq!(control.engine().config().buffer_time, 25);
        assert_eq!(
            control.write_attribute(other, RcbAttribute::BufferTime, &buffer_time, 0),
            Err(RcbError::NotOwner)
        );
        control
            .write_attribute(owner, RcbAttribute::ReportEnabled, &boolean(true), 0)
            .expect("enable");
        assert_eq!(
            control.write_attribute(owner, RcbAttribute::BufferTime, &buffer_time, 0),
            Err(RcbError::Enabled)
        );
    }

    #[test]
    fn round_trips_writable_trigger_options() {
        let mut control = control(ReportClass::Unbuffered);
        let owner = AssociationId(14);
        control.reserve(owner).expect("reserve");
        let expected = TriggerOptions::from_reasons([
            InclusionReason::DataChange,
            InclusionReason::GeneralInterrogation,
        ]);
        let bytes = [expected.encoded_bits()];
        let mut encoded = Vec::new();
        encode_data(
            &Data::BitString(BitString {
                unused_bits: 3,
                bytes: &bytes,
            }),
            &mut encoded,
        )
        .expect("encode triggers");
        control
            .write_attribute(owner, RcbAttribute::TriggerOptions, &encoded, 0)
            .expect("write triggers");
        assert_eq!(control.engine().config().triggers, expected);
    }
}
