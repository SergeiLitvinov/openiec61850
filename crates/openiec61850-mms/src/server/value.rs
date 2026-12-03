//! Mutable model values retained in application byte storage without allocation.
use crate::{
    data::{
        BorrowedData, DataLimits, decode_data_borrowed_with_limits, encode_data_into_with_limits,
    },
    variable_access::{
        VariableAccessError,
        type_description::{BorrowedType, TypeLimits},
    },
};
/// Validated model value stored in an application buffer with an optional resolved schema.
/// Mutations preflight complete Data/schema and capacity before changing any bytes or length.
/// This primitive provides storage ownership; it does not install service authorization or events.
#[derive(Debug)]
pub struct CallerMmsValue<'schema, 'memory> {
    storage: &'memory mut [u8],
    length: usize,
    schema: Option<BorrowedType<'schema>>,
    data_limits: DataLimits,
    type_limits: TypeLimits,
}
impl<'schema, 'memory> CallerMmsValue<'schema, 'memory> {
    /// Attach an already encoded value, retaining only the used prefix and preserving all bytes.
    /// On error the original buffer remains available through the returned attachment error.
    /// # Errors
    /// Invalid length/Data/schema, exceeded quotas or value inconsistent with schema.
    pub fn attach(
        storage: &'memory mut [u8],
        length: usize,
        schema: Option<BorrowedType<'schema>>,
        data_limits: DataLimits,
        type_limits: TypeLimits,
    ) -> Result<Self, CallerMmsValueAttachError<'memory>> {
        let result = storage
            .get(..length)
            .ok_or(VariableAccessError::MissingField(
                "model value within caller storage",
            ))
            .map_err(CallerMmsValueError::from)
            .and_then(|bytes| {
                let value = decode_data_borrowed_with_limits(bytes, data_limits)?;
                check(schema, value, type_limits, data_limits)
            });
        if let Err(error) = result {
            return Err(CallerMmsValueAttachError { storage, error });
        }
        Ok(Self {
            storage,
            length,
            schema,
            data_limits,
            type_limits,
        })
    }
    /// Complete validated encoding borrowing the model; mutation cannot coexist with this view.
    pub fn encoded(&self) -> &[u8] {
        &self.storage[..self.length]
    }
    /// Decode a borrowed value using the retained quotas, without temporary owned containers.
    /// # Errors
    /// Codec errors; successful attachment and mutations maintain this validation invariant.
    pub fn value(&self) -> Result<BorrowedData<'_>, CallerMmsValueError> {
        Ok(decode_data_borrowed_with_limits(
            self.encoded(),
            self.data_limits,
        )?)
    }
    pub(crate) const fn data_limits(&self) -> DataLimits {
        self.data_limits
    }
    /// Encode a local projection through the original model Read engine, without a second model.
    /// Output/type/work/branch limits and atomic output refusal are the same as model projections.
    /// This local primitive grants no remote access or write permission.
    /// # Errors
    /// Retained codec invariant, unsupported/invalid selection, quota or output capacity refusal.
    pub fn encode_projection_into(
        &self,
        selection: Option<crate::variable_access::BorrowedAlternateAccess<'_>>,
        limits: super::CallerMmsReadLimits,
        output: &mut [u8],
    ) -> Result<usize, super::CallerMmsModelError> {
        let value = self
            .value()
            .map_err(|error| super::CallerMmsModelError::Value { index: 0, error })?;
        super::model::encode_value_projection(value, self.schema(), selection, 0, limits, output)
    }
    /// Full byte capacity, including unused tail.
    pub const fn capacity(&self) -> usize {
        self.storage.len()
    }
    /// Optional schema borrowing application nodes or immutable wire bytes.
    pub const fn schema(&self) -> Option<BorrowedType<'schema>> {
        self.schema
    }
    /// Validate a replacement and return its complete canonical length without changing storage.
    /// # Errors
    /// Malformed Data/schema, type mismatch, quotas or insufficient storage.
    pub fn validate(&self, value: BorrowedData<'_>) -> Result<usize, CallerMmsValueError> {
        let length = self.measure_value(value)?;
        if length > self.storage.len() {
            return Err(
                openiec61850_ber::SliceEncodeError::BufferTooSmall { required: length }.into(),
            );
        }
        Ok(length)
    }
    /// Validate a computed value against the retained schema/Data/type quotas and measure its
    /// canonical encoding, without applying this cache's capacity. For computed responses such
    /// as normal SBO tokens, which do not replace the cache. This grants no write permission
    /// or mutation admission: use `validate`, `set` or `set_encoded` for retained replacements.
    /// # Errors
    /// Invalid Data/schema, type mismatch or exceeded original encoding/type quotas.
    pub fn measure_value(&self, value: BorrowedData<'_>) -> Result<usize, CallerMmsValueError> {
        check(self.schema, value, self.type_limits, self.data_limits)?;
        Ok(crate::writer::measured(|writer| {
            crate::data::encode_borrowed_data(value, self.data_limits, writer)
        })?)
    }
    /// Store a typed value canonically after complete preflight; preserve buffer and length on failure.
    /// # Errors
    /// Invalid Data/schema, type mismatch, quota failure or insufficient storage.
    pub fn set(&mut self, value: BorrowedData<'_>) -> Result<(), CallerMmsValueError> {
        check(self.schema, value, self.type_limits, self.data_limits)?;
        let length = encode_data_into_with_limits(value, self.data_limits, self.storage)?;
        self.length = length;
        Ok(())
    }
    /// Store a complete validated wire value, preserving its accepted BER bytes exactly.
    /// # Errors
    /// Invalid Data/schema, mismatch, quotas or insufficient storage; nothing changes on failure.
    pub fn set_encoded(&mut self, encoded: &[u8]) -> Result<(), CallerMmsValueError> {
        self.validate_encoded(encoded)?;
        self.storage[..encoded.len()].copy_from_slice(encoded);
        self.length = encoded.len();
        Ok(())
    }
    /// Validate a complete wire replacement against retained Data/schema limits and byte capacity.
    /// Returns its accepted length without changing the model or rewriting its BER representation.
    /// # Errors
    /// Invalid Data/schema, mismatch, quotas or insufficient model storage.
    pub fn validate_encoded(&self, encoded: &[u8]) -> Result<usize, CallerMmsValueError> {
        let value = decode_data_borrowed_with_limits(encoded, self.data_limits)?;
        check(self.schema, value, self.type_limits, self.data_limits)?;
        if self.storage.len() < encoded.len() {
            return Err(openiec61850_ber::SliceEncodeError::BufferTooSmall {
                required: encoded.len(),
            }
            .into());
        }
        Ok(encoded.len())
    }
    /// Reclaim original storage and used length without zeroing or resumable model state.
    pub fn into_storage(self) -> (&'memory mut [u8], usize) {
        (self.storage, self.length)
    }
}
fn check(
    schema: Option<BorrowedType<'_>>,
    value: BorrowedData<'_>,
    types: TypeLimits,
    data: DataLimits,
) -> Result<(), CallerMmsValueError> {
    if let Some(schema) = schema
        && !schema.check_value(value, types, data)?
    {
        return Err(CallerMmsValueError::TypeMismatch);
    }
    Ok(())
}
/// Failed attachment preserving the application buffer and validation cause without allocation.
#[derive(Debug)]
pub struct CallerMmsValueAttachError<'a> {
    storage: &'a mut [u8],
    error: CallerMmsValueError,
}
impl<'a> CallerMmsValueAttachError<'a> {
    /// Inspect the validation failure without consuming recovery storage.
    pub const fn error(&self) -> &CallerMmsValueError {
        &self.error
    }
    /// Recover untouched storage and the original error.
    pub fn into_parts(self) -> (&'a mut [u8], CallerMmsValueError) {
        (self.storage, self.error)
    }
}
impl core::fmt::Display for CallerMmsValueAttachError<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.error.fmt(f)
    }
}
impl core::error::Error for CallerMmsValueAttachError<'_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Mutable model-value validation or storage failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsValueError {
    /// Malformed Data/schema, resource limits, invalid used length or insufficient bytes.
    Codec(VariableAccessError),
    /// A well-formed value does not conform to the retained resolved schema.
    TypeMismatch,
}
impl core::fmt::Display for CallerMmsValueError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::TypeMismatch => f.write_str("model value does not conform to schema"),
        }
    }
}
impl core::error::Error for CallerMmsValueError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::TypeMismatch => None,
        }
    }
}
impl From<VariableAccessError> for CallerMmsValueError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
impl From<crate::data::DataError> for CallerMmsValueError {
    fn from(e: crate::data::DataError) -> Self {
        Self::Codec(e.into())
    }
}
impl From<openiec61850_ber::SliceEncodeError> for CallerMmsValueError {
    fn from(e: openiec61850_ber::SliceEncodeError) -> Self {
        Self::Codec(e.into())
    }
}

mod seed;
pub use seed::{
    CallerMmsInitializationError, CallerMmsInitializationFailure, CallerMmsInitializationLimits,
    CallerMmsVariableSeed, initialize_caller_model,
};

pub use seed::{CallerMmsValueSeed, initialize_caller_value_sets, initialize_caller_values};
