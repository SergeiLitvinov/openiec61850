//! Atomic startup from immutable engineering seeds into original caller-owned rows.
use super::{CallerMmsValue, CallerMmsValueError, check};
use crate::{
    data::{DataLimits, decode_data_borrowed_with_limits},
    server::{CallerMmsModelLimits, CallerMmsVariable},
    variable_access::{
        ObjectName, VariableAccessError, VariableAccessLimits,
        type_description::{TypeLimits, decode_type_borrowed},
    },
};
/// Immutable resolved process declaration; names and types can remain in flash.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsVariableSeed<'a> {
    /// Complete scoped original name.
    pub name: ObjectName<'a>,
    /// Complete initial MMS Data, copied exactly into application memory.
    pub encoded_value: &'a [u8],
    /// Complete resolved MMS TypeDescription; required even for empty initial strings.
    pub encoded_type: &'a [u8],
    /// Raw peer-write gate; association authorization remains mandatory.
    pub writable: bool,
}
/// Independent startup and retained value/schema quotas.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsInitializationLimits {
    /// Registration quotas, also apply these when attaching the returned rows.
    pub model: CallerMmsModelLimits,
    /// Retained Data validation/mutation quotas.
    pub data: DataLimits,
    /// Retained schema validation quotas.
    pub types: TypeLimits,
    /// Aggregate immutable names, initial values and schemas; checked before mutation.
    pub maximum_encoded_bytes: usize,
}
impl Default for CallerMmsInitializationLimits {
    fn default() -> Self {
        Self {
            model: CallerMmsModelLimits::default(),
            data: DataLimits::default(),
            types: TypeLimits::default(),
            maximum_encoded_bytes: 8 * 1024 * 1024,
        }
    }
}
/// Startup refusal; no buffer has been changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsInitializationError {
    /// Exact seed/buffer cardinality or model/aggregate byte quota.
    Limits,
    /// Duplicate source names.
    Duplicate {
        /// First declaration.
        first: usize,
        /// Repeated declaration.
        second: usize,
    },
    /// Name or schema encoding refused.
    Codec {
        /// Source position.
        index: usize,
        /// Original codec cause.
        error: VariableAccessError,
    },
    /// Source Data/schema or target capacity refused.
    Value {
        /// Source position.
        index: usize,
        /// Original value cause.
        error: CallerMmsValueError,
    },
}
impl core::fmt::Display for CallerMmsInitializationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller model initialization: {self:?}")
    }
}
impl core::error::Error for CallerMmsInitializationError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec { error, .. } => Some(error),
            Self::Value { error, .. } => Some(error),
            _ => None,
        }
    }
}
/// Failed startup retains every original buffer, including unused tails.
#[derive(Debug)]
pub struct CallerMmsInitializationFailure<'m, const N: usize> {
    buffers: [&'m mut [u8]; N],
    error: CallerMmsInitializationError,
}
impl<'m, const N: usize> CallerMmsInitializationFailure<'m, N> {
    /// Detailed original refusal.
    pub const fn error(&self) -> &CallerMmsInitializationError {
        &self.error
    }
    /// Recover all untouched buffers in original order.
    pub fn into_parts(self) -> ([&'m mut [u8]; N], CallerMmsInitializationError) {
        (self.buffers, self.error)
    }
}
impl<const N: usize> core::fmt::Display for CallerMmsInitializationFailure<'_, N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.error.fmt(f)
    }
}
impl<const N: usize> core::error::Error for CallerMmsInitializationFailure<'_, N> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}
/// Initialize a fresh original row array without allocation, XML, unsafe code or callbacks.
/// Preflights the entire table (names, uniqueness, quotas, full schema/Data and every capacity)
/// before copying the first byte. Success preserves buffer tails. Output is the original
/// CallerMmsVariable format: attach it to CallerMmsModel, then install explicit services/policies.
/// This is startup, not live reconfiguration, state restore, authentication or normative proof.
/// # Errors
/// Complete refusal returns every untouched buffer; no partial rows escape.
/// # Panics
/// Only if private schema metadata contradicts the successful full-table preflight.
#[allow(
    clippy::too_many_lines,
    reason = "Keep complete startup preflight and infallible publication together"
)]
pub fn initialize_caller_model<'a, 'm, const N: usize>(
    seeds: &[CallerMmsVariableSeed<'a>],
    buffers: [&'m mut [u8]; N],
    limits: CallerMmsInitializationLimits,
) -> Result<[CallerMmsVariable<'a, 'a, 'm>; N], CallerMmsInitializationFailure<'m, N>> {
    let mut schemas = [None; N];
    let preflight = (|| {
        use CallerMmsInitializationError as E;
        if seeds.len() != N || N > limits.model.max_variables || limits.maximum_encoded_bytes == 0 {
            return Err(E::Limits);
        }
        let names = VariableAccessLimits {
            max_identifier_length: limits.model.max_identifier_length,
            ..VariableAccessLimits::default()
        };
        let mut total = 0usize;
        for (index, seed) in seeds.iter().enumerate() {
            let size = crate::writer::measured(|w| {
                crate::variable_access::borrowed::encode_object_name(seed.name, names, w)
            })
            .map_err(|error| E::Codec { index, error })?;
            for count in [size, seed.encoded_value.len(), seed.encoded_type.len()] {
                total = total
                    .checked_add(count)
                    .filter(|n| *n <= limits.maximum_encoded_bytes)
                    .ok_or(E::Limits)?;
            }
            if let Some(first) = seeds[..index]
                .iter()
                .position(|other| other.name == seed.name)
            {
                return Err(E::Duplicate {
                    first,
                    second: index,
                });
            }
            let schema = prepare_value(
                index,
                seed.encoded_value,
                seed.encoded_type,
                buffers[index].len(),
                limits,
            )?;
            schemas[index] = Some(schema);
        }
        Ok(())
    })();
    if let Err(error) = preflight {
        return Err(CallerMmsInitializationFailure { buffers, error });
    }
    let mut index = 0;
    Ok(buffers.map(|storage| {
        let seed = seeds[index];
        let schema = schemas[index].expect("all source schemas preflighted");
        index += 1;
        storage[..seed.encoded_value.len()].copy_from_slice(seed.encoded_value);
        CallerMmsVariable::new(
            seed.name,
            CallerMmsValue {
                storage,
                length: seed.encoded_value.len(),
                schema: Some(schema),
                data_limits: limits.data,
                type_limits: limits.types,
            },
            seed.writable,
        )
    }))
}

/// Immutable full typed value seed, independent of model names (for group/history storage).
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsValueSeed<'a> {
    /// Complete MMS Data encoding.
    pub encoded_value: &'a [u8],
    /// Complete resolved MMS TypeDescription encoding.
    pub encoded_type: &'a [u8],
}
fn prepare_value<'a>(
    index: usize,
    value: &[u8],
    schema: &'a [u8],
    capacity: usize,
    limits: CallerMmsInitializationLimits,
) -> Result<crate::variable_access::type_description::BorrowedType<'a>, CallerMmsInitializationError>
{
    use CallerMmsInitializationError as E;
    let schema =
        decode_type_borrowed(schema, limits.types).map_err(|error| E::Codec { index, error })?;
    let decoded =
        decode_data_borrowed_with_limits(value, limits.data).map_err(|error| E::Value {
            index,
            error: error.into(),
        })?;
    check(Some(schema), decoded, limits.types, limits.data)
        .map_err(|error| E::Value { index, error })?;
    if capacity < value.len() {
        return Err(E::Value {
            index,
            error: openiec61850_ber::SliceEncodeError::BufferTooSmall {
                required: value.len(),
            }
            .into(),
        });
    }
    Ok(schema)
}
/// Initialize an exact array of independent typed value slots without a second named model.
/// Uses the same Data/schema/capacity validator as initialize_caller_model. Model.max_variables
/// bounds the slot count; data/type and aggregate byte quotas are retained. All slots are
/// preflighted before any copy; failure recovers every untouched buffer, success preserves tails.
/// # Errors
/// Count, quota, schema/Data or any capacity refusal; no partial values are published.
/// # Panics
/// Only if private schema metadata contradicts complete immutable preflight.
pub fn initialize_caller_values<'a, 'm, const N: usize>(
    seeds: &[CallerMmsValueSeed<'a>],
    buffers: [&'m mut [u8]; N],
    limits: CallerMmsInitializationLimits,
) -> Result<[CallerMmsValue<'a, 'm>; N], CallerMmsInitializationFailure<'m, N>> {
    initialize_caller_value_sets(&[seeds], buffers, limits)
}

/// Initialize several ordered immutable value sets as one transaction in caller memory.
/// All sets share the aggregate count/byte quotas. A failure in the final set returns every
/// untouched buffer, including buffers for earlier sets. Empty sets are allowed. This is useful
/// for committed SG groups and private SE working slots that must start together.
/// # Errors
/// Count/size overflow, quota, full schema/Data or any capacity refusal.
/// # Panics
/// Only if immutable source metadata contradicts successful complete preflight.
pub fn initialize_caller_value_sets<'a, 'm, const N: usize>(
    sets: &[&[CallerMmsValueSeed<'a>]],
    buffers: [&'m mut [u8]; N],
    limits: CallerMmsInitializationLimits,
) -> Result<[CallerMmsValue<'a, 'm>; N], CallerMmsInitializationFailure<'m, N>> {
    let mut schemas = [None; N];
    let result = (|| {
        let count = sets
            .iter()
            .try_fold(0usize, |n, set| n.checked_add(set.len()));
        if count != Some(N) || N > limits.model.max_variables || limits.maximum_encoded_bytes == 0 {
            return Err(CallerMmsInitializationError::Limits);
        }
        let mut total = 0usize;
        for (i, seed) in sets.iter().flat_map(|set| set.iter()).enumerate() {
            for count in [seed.encoded_value.len(), seed.encoded_type.len()] {
                total = total
                    .checked_add(count)
                    .filter(|v| *v <= limits.maximum_encoded_bytes)
                    .ok_or(CallerMmsInitializationError::Limits)?;
            }
            schemas[i] = Some(prepare_value(
                i,
                seed.encoded_value,
                seed.encoded_type,
                buffers[i].len(),
                limits,
            )?);
        }
        Ok(())
    })();
    if let Err(error) = result {
        return Err(CallerMmsInitializationFailure { buffers, error });
    }
    let mut index = 0;
    let mut seeds = sets.iter().flat_map(|set| set.iter());
    Ok(buffers.map(|storage| {
        let seed = seeds.next().expect("all value sources preflighted");
        let schema = schemas[index].expect("all value schemas preflighted");
        index += 1;
        storage[..seed.encoded_value.len()].copy_from_slice(seed.encoded_value);
        CallerMmsValue {
            storage,
            length: seed.encoded_value.len(),
            schema: Some(schema),
            data_limits: limits.data,
            type_limits: limits.types,
        }
    }))
}
