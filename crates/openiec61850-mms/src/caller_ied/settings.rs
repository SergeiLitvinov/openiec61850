//! Shared SGCB profile and explicit original-association caller requests.
use super::{
    BorrowedAlternateAccess, BorrowedData, BorrowedDataValues, BorrowedMmsRequest,
    BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariableSpecification, BorrowedVariables,
    BorrowedWriteRequest, ByteStream, CallerDataReference, CallerIedClient, CallerIedClientError,
    CallerMmsPollError, CallerMmsPollTurn, Error, FunctionalConstraint, MmsResponseLimits,
    OperationContext, ReferenceSliceError, fmt,
};
use crate::variable_access::BorrowedAccessResults;

mod session;
pub use session::*;
mod values;
pub use values::*;

/// A single typed multi-variable Read; not a transaction across a changing peer model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingGroupStatus {
    /// Number of groups, nonzero.
    pub number_of_groups: u32,
    /// Active one-based group.
    pub active_group: u32,
    /// Selected edit group, zero when none is selected.
    pub edit_group: u32,
    /// Peer's CnfEdit readback; not inferred as acknowledgement of an earlier write.
    pub confirm_edit: bool,
    /// Exact IEC eight-octet UTC activation time, including clock quality.
    pub last_activation: [u8; 8],
    /// Optional ResvTms; read only when explicitly requested.
    pub reservation_seconds: Option<u32>,
}
/// One explicit state-changing SGCB request. No automatic read-modify-write or retries.
#[derive(Clone, Copy, Debug)]
pub enum SettingGroupCommand {
    /// Activate a nonzero committed group.
    Activate(u32),
    /// Select a nonzero group for edits through SE values.
    SelectEdit(u32),
    /// Confirm staged edits; selection release is determined by the peer, not inferred here.
    ConfirmEdit,
    /// Release the current edit selection with EditSG=0.
    CancelEdit,
}

/// Shared hosted/caller SGCB validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingGroupError {
    /// Exact ordered result count required.
    Count,
    /// Wrong scalar Data alternative.
    Type,
    /// Integer or UTC-time width overflow.
    Width,
    /// Zero/out-of-range group index or inconsistent peer group range.
    Range,
    /// Peer per-field access failure preserved verbatim.
    Denied(i64),
}
impl SettingGroupError {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Count => "unexpected SGCB result count",
            Self::Type => "invalid SGCB field type",
            Self::Width => "invalid SGCB field width",
            Self::Range => "inconsistent SGCB group range",
            Self::Denied(_) => "SGCB field access failure",
        }
    }
}
impl fmt::Display for SettingGroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::Denied(code) = self {
            write!(f, "SGCB access failure {code}")
        } else {
            f.write_str(self.message())
        }
    }
}
impl Error for SettingGroupError {}
impl SettingGroupCommand {
    /// Exact SGCB field and typed value for one explicit command; no follow-up or retry.
    /// # Errors
    /// Zero activation or edit group.
    pub fn borrowed_field(
        self,
    ) -> Result<(&'static str, BorrowedData<'static>), SettingGroupError> {
        Ok(match self {
            Self::Activate(0) | Self::SelectEdit(0) => return Err(SettingGroupError::Range),
            Self::Activate(group) => ("ActSG", BorrowedData::Unsigned(u64::from(group))),
            Self::SelectEdit(group) => ("EditSG", BorrowedData::Unsigned(u64::from(group))),
            Self::ConfirmEdit => ("CnfEdit", BorrowedData::Boolean(true)),
            Self::CancelEdit => ("EditSG", BorrowedData::Unsigned(0)),
        })
    }
}
impl SettingGroupStatus {
    /// Decode exact ordered core fields plus optional explicitly requested ResvTms.
    /// One multi-variable Read does not establish an atomic changing-process snapshot.
    /// # Errors
    /// Result count, per-field access, scalar width/type or group range inconsistency.
    pub fn from_borrowed(
        values: BorrowedAccessResults<'_>,
        reservation: bool,
    ) -> Result<Self, SettingGroupError> {
        Self::decode_core(
            values.iter().map(|result| match result {
                crate::variable_access::BorrowedAccessResult::Success(value) => Ok(value),
                crate::variable_access::BorrowedAccessResult::Failure(code) => {
                    Err(SettingGroupError::Denied(code))
                }
            }),
            values.iter().len(),
            reservation,
        )
    }
    pub(crate) fn decode_core<'a>(
        mut values: impl Iterator<Item = Result<BorrowedData<'a>, SettingGroupError>>,
        count: usize,
        reservation: bool,
    ) -> Result<Self, SettingGroupError> {
        if count != if reservation { 6 } else { 5 } {
            return Err(SettingGroupError::Count);
        }
        let mut next = || values.next().ok_or(SettingGroupError::Count)?;
        let unsigned = |value| match value {
            BorrowedData::Unsigned(value) => {
                u32::try_from(value).map_err(|_| SettingGroupError::Width)
            }
            _ => Err(SettingGroupError::Type),
        };
        let number_of_groups = unsigned(next()?)?;
        let active_group = unsigned(next()?)?;
        let edit_group = unsigned(next()?)?;
        let BorrowedData::Boolean(confirm_edit) = next()? else {
            return Err(SettingGroupError::Type);
        };
        let BorrowedData::UtcTime(last_activation) = next()? else {
            return Err(SettingGroupError::Type);
        };
        let last_activation: [u8; 8] = last_activation
            .try_into()
            .map_err(|_| SettingGroupError::Width)?;
        let reservation_seconds = if reservation {
            Some(unsigned(next()?)?)
        } else {
            None
        };
        if number_of_groups == 0
            || active_group == 0
            || active_group > number_of_groups
            || edit_group > number_of_groups
        {
            return Err(SettingGroupError::Range);
        }
        Ok(Self {
            number_of_groups,
            active_group,
            edit_group,
            confirm_edit,
            last_activation,
            reservation_seconds,
        })
    }
}
/// Borrowed explicit LD/LN.SGCB address, preserving the existing SP/129-byte subset.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingGroupReference<'a> {
    name: &'a str,
}
impl<'a> CallerSettingGroupReference<'a> {
    /// Validate the exact bounded SGCB suffix, no default logical node or reserved name guessed.
    /// # Errors
    /// Wrong SGCB notation, grammar or complete mapped identifier bound.
    pub fn new(name: &'a str) -> Result<Self, ReferenceSliceError> {
        if name.len() > 259
            || name
                .rsplit_once('.')
                .is_none_or(|(_, suffix)| suffix != "SGCB")
            || name
                .split_once('/')
                .is_none_or(|(_, path)| path.split('.').count() != 2)
        {
            return Err(crate::data_reference::ReferenceError::InvalidSyntax.into());
        }
        let result = Self { name };
        let mut item = [0u8; 129];
        result.field_into("NumOfSG", 129, &mut item)?;
        Ok(result)
    }
    /// Map one SGCB field through the shared bounded SP reference grammar.
    /// # Errors
    /// Invalid field/reference or insufficient identifier storage.
    pub fn field_into<'m>(
        self,
        field: &str,
        maximum: usize,
        item: &'m mut [u8],
    ) -> Result<CallerDataReference<'m>, ReferenceSliceError>
    where
        'a: 'm,
    {
        CallerDataReference::attribute_into(
            self.name,
            FunctionalConstraint::SETPOINT,
            field,
            maximum.min(129),
            item,
        )
    }
}
impl CallerSettingGroupReference<'_> {
    fn setting_group_layout(
        self,
        maximum: usize,
        capacity: usize,
        reservation: bool,
    ) -> Result<([usize; 6], usize), ReferenceSliceError> {
        let names = ["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"];
        let count = if reservation { 6 } else { 5 };
        let mut lengths = [0usize; 6];
        let mut total = 0usize;
        let mut scratch = [0u8; 129];
        for (index, name) in names[..count].iter().enumerate() {
            lengths[index] = self.field_into(name, maximum, &mut scratch)?.item().len();
            total = total
                .checked_add(lengths[index])
                .ok_or(crate::data_reference::ReferenceError::IdentifierTooLong)?;
        }
        if capacity < total {
            return Err(ReferenceSliceError::BufferTooSmall {
                required: total,
                available: capacity,
            });
        }
        Ok((lengths, total))
    }
    /// Build the exact ordered SGCB Read in application-owned identifier/variable storage.
    /// Preflight all mappings and total capacity before writing any storage byte.
    /// # Errors
    /// Invalid reference/identifier or insufficient packed item capacity.
    pub fn read_request_into<'m>(
        self,
        reservation: bool,
        maximum: usize,
        item: &'m mut [u8],
        variables: &'m mut [BorrowedVariableSpecification<'m>; 6],
    ) -> Result<BorrowedReadRequest<'m>, ReferenceSliceError>
    where
        Self: 'm,
    {
        let names = ["NumOfSG", "ActSG", "EditSG", "CnfEdit", "LActTm", "ResvTms"];
        let count = if reservation { 6 } else { 5 };
        let (lengths, total) = self.setting_group_layout(maximum, item.len(), reservation)?;
        let mut remaining = &mut item[..total];
        for (index, name) in names[..count].iter().enumerate() {
            let (field, rest) = remaining.split_at_mut(lengths[index]);
            remaining = rest;
            variables[index] = BorrowedVariableSpecification {
                name: self.field_into(name, maximum, field)?.object_name(),
                alternate_access: None,
            };
        }
        Ok(BorrowedReadRequest {
            specification_with_result: false,
            variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                &variables[..count],
            )),
        })
    }
}
impl CallerIedClient<'_, '_, '_, '_> {
    fn setting_group_layout(
        &self,
        reference: CallerSettingGroupReference<'_>,
        reservation: bool,
    ) -> Result<([usize; 6], usize), ReferenceSliceError> {
        reference.setting_group_layout(
            self.limits.max_identifier_length,
            self.item.len(),
            reservation,
        )
    }
    /// Queue all five core SGCB fields and optional ResvTms in one typed Read.
    /// The existing mapped-item workspace must fit the sum of complete field item strings.
    /// Every mapping/total capacity is preflighted before writing any workspace byte.
    /// # Errors
    /// Grammar/identifier or complete packed-workspace capacity, original MMS admission.
    pub fn read_setting_group<E>(
        &mut self,
        reference: CallerSettingGroupReference<'_>,
        reservation: bool,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let empty = BorrowedVariableSpecification {
            name: crate::variable_access::ObjectName::VmdSpecific(b""),
            alternate_access: None,
        };
        let mut variables = [empty; 6];
        let request = reference.read_request_into(
            reservation,
            self.limits.max_identifier_length,
            self.item,
            &mut variables,
        )?;
        Ok(self
            .client
            .queue_next(deadline, BorrowedMmsRequest::Read(request), self.limits)?)
    }
    /// Queue one explicit Activate/SelectEdit/Confirm/Cancel Write, no implicit follow-up.
    /// # Errors
    /// Zero group, complete reference mapping or original Write admission failure.
    pub fn command_setting_group<E>(
        &mut self,
        reference: CallerSettingGroupReference<'_>,
        command: SettingGroupCommand,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let (name, value) = command
            .borrowed_field()
            .map_err(CallerIedClientError::SettingGroup)?;
        let mapped = reference.field_into(name, self.limits.max_identifier_length, self.item)?;
        let variables = [BorrowedVariableSpecification {
            name: mapped.object_name(),
            alternate_access: None,
        }];
        let values = [value];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
                values: BorrowedDataValues::from_slice(&values),
            }),
            self.limits,
        )?)
    }
}
