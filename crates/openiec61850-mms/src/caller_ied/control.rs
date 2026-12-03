//! Shared checked control payloads and original-association caller IED requests.
//! The existing provisional owned profile applies; orchestration/termination remain explicit.
mod discovery;
pub use discovery::*;
mod session;
pub use session::*;
mod termination;
pub use termination::{CallerTerminationBinding, validate_control_schema};
mod types;
use super::{
    BorrowedData, BorrowedMmsRequest, BorrowedReadRequest, BorrowedVariableAccess,
    BorrowedVariableSpecification, BorrowedVariables, BorrowedWriteRequest, ByteStream,
    CallerDataReference, CallerIedClient, CallerIedClientError, CallerMmsPollError,
    CallerMmsPollTurn, Error, FunctionalConstraint, MmsResponseLimits, OperationContext,
    ReferenceSliceError, fmt,
};
use crate::{
    BitString,
    data::{BorrowedDataValues, DataLimits},
    variable_access::type_description::{BorrowedType, BorrowedTypeDescription, TypeLimits},
};
pub use types::{CommandTermination, ControlChecks, ControlModel, ControlOrigin};

pub(crate) fn scheduled_activation(time: Option<[u8; 8]>) -> bool {
    // The final UTC octet carries clock quality, outside seconds and fraction.
    time.is_some_and(|bytes| bytes[..7] != [0; 7])
}

/// One explicitly addressed control attribute; CF.ctlModel versus CO service fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerControlAttribute {
    /// Peer model discovery, read only here.
    Model,
    /// Normal-security SBO selection Read.
    Select,
    /// Enhanced SBO command selection Write.
    SelectWithValue,
    /// Oper Write acceptance is not enhanced command termination.
    Operate,
    /// Explicit Cancel Write, never issued automatically.
    Cancel,
}
impl CallerControlAttribute {
    fn suffix(self) -> &'static str {
        match self {
            Self::Model => "ctlModel",
            Self::Select => "SBO",
            Self::SelectWithValue => "SBOw",
            Self::Operate => "Oper",
            Self::Cancel => "Cancel",
        }
    }
    fn writable(self) -> bool {
        matches!(self, Self::SelectWithValue | Self::Operate | Self::Cancel)
    }
}
/// Control profile/preflight failure before request admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerControlError {
    /// Status-only zero or unsupported peer ctlModel integer.
    Model,
    /// Not a named supported five-to-seven-field structure or duplicate/missing names.
    Schema,
    /// Origin category/identifier exceeds existing profile.
    Origin,
    /// Value does not conform to the peer schema or configured tree/Data quotas.
    Value,
    /// Complete encoded Data does not fit caller workspace.
    Capacity,
    /// operTm requested but absent in this peer schema.
    TimeActivation,
    /// Conflicting matching terminations in one report.
    TerminationConflict,
    /// Payload requested for an observation/normal SBO Read attribute.
    ReadOnly,
}
impl fmt::Display for CallerControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "caller control: {self:?}")
    }
}
impl Error for CallerControlError {}
impl ControlModel {
    /// Decode ctlModel from an observed successful Integer scalar.
    /// # Errors
    /// Status-only zero or unknown model.
    pub fn from_wire(value: i64) -> Result<Self, CallerControlError> {
        match value {
            1 => Ok(Self::DirectNormal),
            2 => Ok(Self::SboNormal),
            3 => Ok(Self::DirectEnhanced),
            4 => Ok(Self::SboEnhanced),
            _ => Err(CallerControlError::Model),
        }
    }
}
/// Borrowed control object address; nested object paths share the existing reference grammar.
#[derive(Clone, Copy)]
pub struct CallerControlReference<'a> {
    reference: &'a str,
}

impl fmt::Debug for CallerControlReference<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlReference")
            .finish_non_exhaustive()
    }
}
impl<'a> CallerControlReference<'a> {
    /// Validate conservative IEC object reference under the existing 256-byte control profile.
    /// # Errors
    /// Invalid grammar or insufficient longest suffix headroom.
    pub fn new(reference: &'a str) -> Result<Self, ReferenceSliceError> {
        let mut scratch = [0u8; 256];
        CallerDataReference::attribute_into(
            reference,
            FunctionalConstraint::CONFIGURATION,
            "ctlModel",
            256,
            &mut scratch,
        )?;
        Ok(Self { reference })
    }
    /// Complete mapped item admission before any destination writes.
    /// # Errors
    /// Grammar, full identifier quota or destination capacity.
    pub fn attribute_into<'m>(
        self,
        attribute: CallerControlAttribute,
        maximum: usize,
        item: &'m mut [u8],
    ) -> Result<CallerDataReference<'m>, ReferenceSliceError>
    where
        'a: 'm,
    {
        let fc = if attribute == CallerControlAttribute::Model {
            FunctionalConstraint::CONFIGURATION
        } else {
            FunctionalConstraint::CONTROL
        };
        CallerDataReference::attribute_into(self.reference, fc, attribute.suffix(), maximum, item)
    }
}
/// Ephemeral command inputs; keep schema/value provenance and command-number policy explicit.
#[derive(Clone, Copy)]
pub struct CallerControlCommand<'a> {
    /// Borrowed ctlVal, checked against the exact supplied peer schema.
    pub value: BorrowedData<'a>,
    /// Explicit bounded application origin.
    pub origin: ControlOrigin<'a>,
    /// Exact IEC UTC-time bytes supplied by application.
    pub timestamp: [u8; 8],
    /// Optional activation time, admitted only when schema contains operTm.
    pub operate_at: Option<[u8; 8]>,
    /// Test command flag.
    pub test: bool,
    /// Explicit wire checks.
    pub checks: ControlChecks,
}

impl fmt::Debug for CallerControlCommand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlCommand")
            .field("origin", &self.origin)
            .field("test", &self.test)
            .field("checks", &self.checks)
            .field("scheduled", &scheduled_activation(self.operate_at))
            .finish_non_exhaustive()
    }
}
/// Sealed schema-checked command payload backed by independent caller encoded Data storage.
#[derive(Clone, Copy)]
pub struct CallerControlPayload<'a> {
    attribute: CallerControlAttribute,
    value: BorrowedData<'a>,
}

impl fmt::Debug for CallerControlPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallerControlPayload")
            .field("attribute", &self.attribute)
            .finish_non_exhaustive()
    }
}
impl<'a> CallerControlPayload<'a> {
    /// Checked outgoing service field.
    pub const fn attribute(self) -> CallerControlAttribute {
        self.attribute
    }
    /// Inspect checked Data without relinquishing its buffer borrow.
    pub const fn value(self) -> BorrowedData<'a> {
        self.value
    }
}
impl CallerControlCommand<'_> {
    fn field_value<'a>(
        &'a self,
        name: &[u8],
        number: u8,
        normalize_time: bool,
        origin: &'a [BorrowedData<'a>; 2],
    ) -> Result<(u8, BorrowedData<'a>), CallerControlError> {
        Ok(match name {
            b"ctlVal" => (1, self.value),
            b"operTm" => (
                2,
                BorrowedData::UtcTime(self.operate_at.as_ref().unwrap_or(&[0; 8])),
            ),
            b"origin" => (
                4,
                BorrowedData::Structure(BorrowedDataValues::from_slice(origin)),
            ),
            b"ctlNum" => (8, BorrowedData::Unsigned(u64::from(number))),
            b"T" => (
                16,
                BorrowedData::UtcTime(if normalize_time {
                    &[0; 8]
                } else {
                    &self.timestamp
                }),
            ),
            b"Test" => (32, BorrowedData::Boolean(self.test)),
            b"Check" => (
                64,
                BorrowedData::BitString(BitString {
                    unused_bits: 6,
                    bytes: &self.checks.0,
                }),
            ),
            _ => return Err(CallerControlError::Schema),
        })
    }
    /// Build exact schema-ordered command in independent caller encoded Data storage after all admission checks.
    /// The payload retains neither command nor schema inputs and can outlive them.
    /// normalize_time selects zero T for explicit selection/command comparison policy,
    /// matching the existing owned builder; it does not invent wall-clock timestamps.
    /// Number is supplied explicitly and never consumed implicitly by this scalar API.
    /// # Errors
    /// Readonly attribute, invalid origin/schema/time request, wrong Data shape/quotas.
    #[allow(
        clippy::too_many_arguments,
        reason = "Caller supplies independent schema, data limits and destination storage"
    )]
    pub fn payload_into<'a>(
        &self,
        attribute: CallerControlAttribute,
        schema: BorrowedType<'_>,
        number: u8,
        normalize_time: bool,
        types: TypeLimits,
        data: DataLimits,
        output: &'a mut [u8],
    ) -> Result<CallerControlPayload<'a>, CallerControlError> {
        if !attribute.writable() {
            return Err(CallerControlError::ReadOnly);
        }
        if self.origin.category > 8 || self.origin.identifier.len() > 64 {
            return Err(CallerControlError::Origin);
        }
        let BorrowedTypeDescription::Structure(components) = schema.node() else {
            return Err(CallerControlError::Schema);
        };
        let count = components.iter().len();
        if !(5..=7).contains(&count) {
            return Err(CallerControlError::Schema);
        }
        let local_origin = [
            BorrowedData::Integer(i64::from(self.origin.category)),
            BorrowedData::OctetString(self.origin.identifier),
        ];
        let mut local = [BorrowedData::Boolean(false); 7];
        let mut seen = 0u8;
        for (index, field) in components.iter().enumerate() {
            let name = field.name.ok_or(CallerControlError::Schema)?;
            let (bit, value) = self.field_value(name, number, normalize_time, &local_origin)?;
            if seen & bit != 0 {
                return Err(CallerControlError::Schema);
            }
            seen |= bit;
            local[index] = value;
        }
        if seen & 0b0011_1101 != 0b0011_1101 {
            return Err(CallerControlError::Schema);
        }
        if self.operate_at.is_some() && seen & 2 == 0 {
            return Err(CallerControlError::TimeActivation);
        }
        let valid = schema
            .check_value(
                BorrowedData::Structure(BorrowedDataValues::from_slice(&local[..count])),
                types,
                data,
            )
            .map_err(|_| CallerControlError::Value)?;
        if !valid {
            return Err(CallerControlError::Value);
        }
        let value = BorrowedData::Structure(BorrowedDataValues::from_slice(&local[..count]));
        let length = crate::data::encode_data_into_with_limits(value, data, output)
            .map_err(|_| CallerControlError::Capacity)?;
        let value = crate::data::decode_data_borrowed_with_limits(&output[..length], data)
            .map_err(|_| CallerControlError::Value)?;
        Ok(CallerControlPayload { attribute, value })
    }
}
impl CallerIedClient<'_, '_, '_, '_> {
    /// Read CF.ctlModel on the original association; interpret the successful scalar explicitly.
    /// # Errors
    /// Complete reference mapping or original MMS admission error.
    pub fn read_control_model<E>(
        &mut self,
        reference: CallerControlReference<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        self.read_control_attribute(reference, CallerControlAttribute::Model, deadline)
    }
    /// Normal SBO Read; successful reply must be checked against the exact expected peer token.
    /// No local selection ownership is inferred by this scalar operation.
    /// # Errors
    /// Mapping or original MMS admission error.
    pub fn select_control<E>(
        &mut self,
        reference: CallerControlReference<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        self.read_control_attribute(reference, CallerControlAttribute::Select, deadline)
    }
    fn read_control_attribute<E>(
        &mut self,
        reference: CallerControlReference<'_>,
        attribute: CallerControlAttribute,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped =
            reference.attribute_into(attribute, self.limits.max_identifier_length, self.item)?;
        let variables = [BorrowedVariableSpecification {
            name: mapped.object_name(),
            alternate_access: None,
        }];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
            }),
            self.limits,
        )?)
    }
    /// Discover exact online type metadata for a CO service or CF.ctlModel attribute.
    /// Copy/retain schema provenance before receive reuse; this is not an atomic model snapshot.
    /// # Errors
    /// Mapping, type quotas or original MMS admission error.
    pub fn control_attributes<E>(
        &mut self,
        reference: CallerControlReference<'_>,
        attribute: CallerControlAttribute,
        types: TypeLimits,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped =
            reference.attribute_into(attribute, self.limits.max_identifier_length, self.item)?;
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name: mapped.object_name(),
                limits: types,
            },
            self.limits,
        )?)
    }
    /// Queue sealed schema-checked SBOw/Oper/Cancel synchronously; original IDs/deadline preserved.
    /// No implicit selection, retry, command-number allocation or enhanced termination claim.
    /// # Errors
    /// Complete mapping or original Write admission error.
    pub fn write_control<E>(
        &mut self,
        reference: CallerControlReference<'_>,
        payload: CallerControlPayload<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = reference.attribute_into(
            payload.attribute,
            self.limits.max_identifier_length,
            self.item,
        )?;
        let variables = [BorrowedVariableSpecification {
            name: mapped.object_name(),
            alternate_access: None,
        }];
        let values = [payload.value];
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
