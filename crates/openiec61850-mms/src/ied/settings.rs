//! Explicit SGCB operations over the existing typed Read/Write services.
//! IEC 61850-7-2/8-1 profile: PROVISIONAL, matching the existing bounded server model.
use super::{DataSelection, blocking::IedError};
#[cfg(feature = "std")]
use crate::ied::blocking::BlockingIedClient;
use crate::{
    data::Data,
    data_reference::{DataReference, FunctionalConstraint},
    runner::{OwnedData, ReadResult},
};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::str::FromStr;
use openiec61850_platform::ByteStream;
#[cfg(feature = "std")]
use openiec61850_platform::OperationContext;
/// Validated SGCB reference in LD/LN.SGCB notation.
#[derive(Clone, Debug)]
pub struct SettingGroupReference {
    name: String,
}
impl SettingGroupReference {
    pub(crate) fn domain(&self) -> &str {
        self.name.split_once('/').expect("validated SGCB").0
    }
    /// Parse a bounded SGCB reference without assuming a default logical node.
    /// # Errors
    /// Invalid syntax, wrong SGCB suffix or an oversized mapped identifier.
    pub fn parse(name: &str) -> Result<Self, &'static str> {
        if name.len() > 259
            || name
                .rsplit_once('.')
                .is_none_or(|(_, suffix)| suffix != "SGCB")
            || name
                .split_once('/')
                .is_none_or(|(_, item)| item.split('.').count() != 2)
        {
            return Err("expected bounded LD/LN.SGCB");
        }
        let value = Self { name: name.into() };
        value.field("NumOfSG")?;
        Ok(value)
    }
    fn field(&self, field: &str) -> Result<DataReference, &'static str> {
        DataReference::parse(
            &format!("{}.{field}", self.name),
            FunctionalConstraint::from_str("SP").map_err(|_| "unsupported SP constraint")?,
            129,
        )
        .map_err(|_| "invalid SGCB reference")
    }
    fn selections(&self, reservation: bool) -> Result<Vec<DataSelection>, &'static str> {
        let mut names = vec!["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm"];
        if reservation {
            names.push("ResvTms");
        }
        names
            .into_iter()
            .map(|name| self.field(name).map(DataSelection::new))
            .collect()
    }
}
pub use crate::caller_ied::settings::{SettingGroupCommand, SettingGroupStatus};
impl SettingGroupCommand {
    fn field(self) -> Result<(&'static str, Data<'static>), &'static str> {
        self.borrowed_field()
            .map(|(field, value)| (field, value.to_owned()))
            .map_err(super::super::caller_ied::settings::SettingGroupError::message)
    }
}
impl<S: ByteStream> super::IedClient<S> {
    /// Queue the five core fields and optional ResvTms without I/O. Poll for an
    /// ordinary correlated Read event and use SettingGroupStatus::from_results.
    /// # Errors
    /// Invalid reference, request limits or client state.
    pub fn begin_setting_group_read(
        &mut self,
        reference: &SettingGroupReference,
        reservation: bool,
        deadline_ms: u64,
    ) -> Result<u32, IedError<S::Error>> {
        let selections = reference
            .selections(reservation)
            .map_err(IedError::Invalid)?;
        Ok(self.read_values(&selections, deadline_ms)?)
    }
    /// Queue one explicit edit/confirm/activate/cancel Write without I/O or replay.
    /// # Errors
    /// Zero group, invalid reference, request limits or client state.
    pub fn begin_setting_group_command(
        &mut self,
        reference: &SettingGroupReference,
        command: SettingGroupCommand,
        deadline_ms: u64,
    ) -> Result<u32, IedError<S::Error>> {
        let (field, value) = command.field().map_err(IedError::Invalid)?;
        let field = reference.field(field).map_err(IedError::Invalid)?;
        Ok(self.write_value(&field, value, deadline_ms)?)
    }
}
impl SettingGroupStatus {
    /// Validate an ordered Read's exact count, types, widths and group ranges.
    /// Access failures retain the peer's per-field code. This is not an atomic
    /// snapshot of a changing remote process model.
    /// # Errors
    /// Access failure, wrong count/type/width or inconsistent group range.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "Owned response API consumes results while borrowing timestamp bytes during validation"
    )]
    pub fn from_results<E>(
        values: Vec<ReadResult>,
        reservation: bool,
    ) -> Result<Self, IedError<E>> {
        use crate::{caller_ied::settings::SettingGroupError, data::BorrowedData};
        let count = values.len();
        let values = values.iter().map(|value| match value {
            ReadResult::Failure(code) => Err(SettingGroupError::Denied(*code)),
            ReadResult::Success(OwnedData::Unsigned(value)) => Ok(BorrowedData::Unsigned(*value)),
            ReadResult::Success(OwnedData::Boolean(value)) => Ok(BorrowedData::Boolean(*value)),
            ReadResult::Success(OwnedData::UtcTime(value)) => Ok(BorrowedData::UtcTime(value)),
            ReadResult::Success(_) => Err(SettingGroupError::Type),
        });
        Self::decode_core(values, count, reservation).map_err(|error| match error {
            SettingGroupError::Denied(code) => IedError::Access(code),
            _ => IedError::Invalid(error.message()),
        })
    }
}
#[cfg(feature = "std")]
impl<S: ByteStream> BlockingIedClient<'_, S> {
    /// Read the five core SGCB fields and optionally ResvTms in one request.
    /// # Errors
    /// Remote failure, malformed field types/ranges, cancellation or deadline.
    pub fn read_setting_group(
        &mut self,
        reference: &SettingGroupReference,
        reservation: bool,
        context: OperationContext<'_>,
    ) -> Result<SettingGroupStatus, IedError<S::Error>> {
        let selections = reference
            .selections(reservation)
            .map_err(IedError::Invalid)?;
        SettingGroupStatus::from_results(self.read_values(&selections, context)?, reservation)
    }
    /// Send exactly one SGCB change, preserving explicit edit/confirm/activate separation.
    /// # Errors
    /// Zero group, invalid state/reference, remote rejection or uncertain transport outcome.
    pub fn command_setting_group(
        &mut self,
        reference: &SettingGroupReference,
        command: SettingGroupCommand,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let (field, value) = command.field().map_err(IedError::Invalid)?;
        let field = reference.field(field).map_err(IedError::Invalid)?;
        self.write_value(&field, value, context)
    }
}
