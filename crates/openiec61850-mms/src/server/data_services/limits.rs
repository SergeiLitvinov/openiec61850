//! Shared intersections for composed caller service request/response profiles.
use crate::{data::DataLimits, variable_access::VariableAccessLimits};
pub(in crate::server) fn intersection(
    a: VariableAccessLimits,
    b: VariableAccessLimits,
) -> VariableAccessLimits {
    VariableAccessLimits {
        max_items: a.max_items.min(b.max_items),
        max_identifier_length: a.max_identifier_length.min(b.max_identifier_length),
        max_alternate_access_depth: a
            .max_alternate_access_depth
            .min(b.max_alternate_access_depth),
        data: data_intersection(a.data, b.data),
    }
}
pub(in crate::server) fn data_intersection(a: DataLimits, b: DataLimits) -> DataLimits {
    DataLimits {
        max_encoded_size: a.max_encoded_size.min(b.max_encoded_size),
        max_depth: a.max_depth.min(b.max_depth),
        max_values: a.max_values.min(b.max_values),
        max_value_octets: a.max_value_octets.min(b.max_value_octets),
    }
}
