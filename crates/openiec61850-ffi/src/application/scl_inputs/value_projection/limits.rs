//! Explicit copied quotas for the existing shared SCL projection operation.
use crate::application::{OPENIEC61850_STATUS_INVALID_ARGUMENT, boundary};
use openiec61850_mms::{
    data::DataLimits, ied::scl_values::InputProjectionLimits,
    variable_access::type_description::TypeLimits,
};

/// Per-observation/per-projection quotas. Initialize with scl_projection_limits_default.
/// Counts/bytes must be nonzero; depths are 1..=64. These are cooperative protocol/schema
/// bounds, not an allocator reservation or a preemptive CPU budget. Connection limits still apply.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenIec61850SclProjectionLimits {
    /// Complete publisher columns, including unselected columns.
    pub max_members: usize,
    /// Selected SCL input rows.
    pub max_inputs: usize,
    /// Total stored canonical column schema octets.
    pub max_schema_octets: usize,
    /// Total encoded value octets per subsequent projection batch.
    pub max_value_octets: usize,
    /// Complete type response/standalone schema octets, intersected with connection limits.
    pub max_type_pdu_octets: usize,
    /// Type-tree depth; root at one, maximum 64.
    pub max_type_depth: usize,
    /// Total nodes per type tree; array cardinality is not expanded.
    pub max_type_nodes: usize,
    /// Name octets per type identifier.
    pub max_type_identifier_octets: usize,
    /// Encoded MMS Data octets per supplied value.
    pub max_data_encoded_octets: usize,
    /// MMS Data nesting depth, maximum 64.
    pub max_data_depth: usize,
    /// MMS Data values per batch/tree, as enforced by the shared projection.
    pub max_data_values: usize,
    /// Octets per MMS Data scalar value.
    pub max_data_value_octets: usize,
}
impl Default for OpenIec61850SclProjectionLimits {
    fn default() -> Self {
        let limits = InputProjectionLimits::default();
        Self {
            max_members: limits.max_members,
            max_inputs: limits.max_inputs,
            max_schema_octets: limits.max_schema_octets,
            max_value_octets: limits.max_value_octets,
            max_type_pdu_octets: limits.types.max_pdu_size,
            max_type_depth: limits.types.max_depth,
            max_type_nodes: limits.types.max_nodes,
            max_type_identifier_octets: limits.types.max_identifier_length,
            max_data_encoded_octets: limits.data.max_encoded_size,
            max_data_depth: limits.data.max_depth,
            max_data_values: limits.data.max_values,
            max_data_value_octets: limits.data.max_value_octets,
        }
    }
}
impl OpenIec61850SclProjectionLimits {
    pub(in crate::application) fn checked(self) -> Result<InputProjectionLimits, i32> {
        let counts = [
            self.max_members,
            self.max_inputs,
            self.max_schema_octets,
            self.max_value_octets,
            self.max_type_pdu_octets,
            self.max_type_nodes,
            self.max_type_identifier_octets,
            self.max_data_encoded_octets,
            self.max_data_values,
            self.max_data_value_octets,
        ];
        if counts.contains(&0)
            || !(1..=64).contains(&self.max_type_depth)
            || !(1..=64).contains(&self.max_data_depth)
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        Ok(InputProjectionLimits {
            max_members: self.max_members,
            max_inputs: self.max_inputs,
            max_schema_octets: self.max_schema_octets,
            max_value_octets: self.max_value_octets,
            types: TypeLimits {
                max_pdu_size: self.max_type_pdu_octets,
                max_depth: self.max_type_depth,
                max_nodes: self.max_type_nodes,
                max_identifier_length: self.max_type_identifier_octets,
            },
            data: DataLimits {
                max_encoded_size: self.max_data_encoded_octets,
                max_depth: self.max_data_depth,
                max_values: self.max_data_values,
                max_value_octets: self.max_data_value_octets,
            },
        })
    }
}
/// Copy the current default quotas; no I/O, allocation or retained pointer.
/// # Safety
/// Aligned writable result, live and exclusively accessible through return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_scl_projection_limits_default(
    out: *mut OpenIec61850SclProjectionLimits,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || !crate::valid_byte_range(
                out.cast(),
                core::mem::size_of::<OpenIec61850SclProjectionLimits>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        unsafe { out.write(OpenIec61850SclProjectionLimits::default()) };
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_defaults_match_core_and_all_zero_or_invalid_depth_quotas_refuse() {
        let defaults = OpenIec61850SclProjectionLimits::default();
        let native = defaults.checked().unwrap();
        let core = InputProjectionLimits::default();
        assert_eq!(native.types, core.types);
        assert_eq!(native.data, core.data);
        assert_eq!(
            (
                native.max_members,
                native.max_inputs,
                native.max_schema_octets,
                native.max_value_octets
            ),
            (
                core.max_members,
                core.max_inputs,
                core.max_schema_octets,
                core.max_value_octets
            )
        );
        let fields: [fn(&mut OpenIec61850SclProjectionLimits) -> &mut usize; 12] = [
            |v| &mut v.max_members,
            |v| &mut v.max_inputs,
            |v| &mut v.max_schema_octets,
            |v| &mut v.max_value_octets,
            |v| &mut v.max_type_pdu_octets,
            |v| &mut v.max_type_depth,
            |v| &mut v.max_type_nodes,
            |v| &mut v.max_type_identifier_octets,
            |v| &mut v.max_data_encoded_octets,
            |v| &mut v.max_data_depth,
            |v| &mut v.max_data_values,
            |v| &mut v.max_data_value_octets,
        ];
        for field in fields {
            let mut value = defaults;
            *field(&mut value) = 0;
            assert!(value.checked().is_err());
        }
        for depth in [65, usize::MAX] {
            assert!(
                OpenIec61850SclProjectionLimits {
                    max_type_depth: depth,
                    ..defaults
                }
                .checked()
                .is_err()
            );
            assert!(
                OpenIec61850SclProjectionLimits {
                    max_data_depth: depth,
                    ..defaults
                }
                .checked()
                .is_err()
            );
        }
        assert_eq!(
            unsafe { openiec61850_scl_projection_limits_default(core::ptr::null_mut()) },
            OPENIEC61850_STATUS_INVALID_ARGUMENT
        );
        let mut output = defaults;
        assert_eq!(
            unsafe { openiec61850_scl_projection_limits_default(&raw mut output) },
            0
        );
        assert_eq!(output, defaults);
    }
}
