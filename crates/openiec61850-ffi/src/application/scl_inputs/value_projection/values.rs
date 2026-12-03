//! Detached selected results, scalar inspection and explicit copying without borrowed C pointers.
use super::{
    BorrowedData, InputProjectionLimits, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_MALFORMED_INPUT, boundary, decode_data_borrowed_with_limits, handle,
};
use crate::application::copy_result;
use openiec61850_mms::data::{encode_data_into_with_limits, encoded_data_size};
/// Detached immutable selected values. Does not retain XML/schema/input/projection pointers.
pub struct OpenIec61850ProjectedValues {
    values: Vec<Vec<u8>>,
}
/// Copied scalar metadata. Unused fields are zero; composite/string data use the copy API.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ProjectedValue {
    /// MMS Data tag: 1 Array,2 Structure,3 Boolean,4 BitString,5 Integer,6 Unsigned,
    /// 7 Float,9 Octets,10 VisibleString,11 GeneralizedTime,12 BinaryTime,13 BCD,
    /// 14 BooleanArray,15 OID,16 MMSString,17 UTC.
    pub kind: u32,
    /// Signed Integer/BCD, zero for other types.
    pub integer: i64,
    /// Unsigned value or Boolean 0/1, zero otherwise.
    pub unsigned_value: u64,
    /// Exact IEEE bits when kind=7 and bits=32/64, including NaN payloads; zero otherwise.
    pub float_bits: u64,
    /// BitString/BooleanArray logical bits, or supported IEEE format width; zero otherwise.
    pub bits: usize,
    /// Immediate container child count; zero for scalars.
    pub children: usize,
    /// Complete canonical Data TLV octets.
    pub encoded_octets: usize,
    /// Exact BER contents octets (bit string includes its unused-bit octet).
    pub content_octets: usize,
}
pub(super) fn encode(selected: Vec<BorrowedData<'_>>) -> Result<OpenIec61850ProjectedValues, i32> {
    Ok(OpenIec61850ProjectedValues {
        values: encode_rows(selected, InputProjectionLimits::default())?,
    })
}
pub(in crate::application) fn encode_rows(
    selected: Vec<BorrowedData<'_>>,
    limits: InputProjectionLimits,
) -> Result<Vec<Vec<u8>>, i32> {
    let mut sizes = Vec::with_capacity(selected.len());
    let mut bytes = 0usize;
    let mut nodes = 0usize;
    for value in &selected {
        count_nodes(*value, &mut nodes, limits.data.max_values)?;
        let size = encoded_data_size(*value, limits.data)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        bytes = bytes
            .checked_add(size)
            .filter(|n| *n <= limits.max_value_octets)
            .ok_or(OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        sizes.push(size);
    }
    let mut values = Vec::with_capacity(selected.len());
    for (value, size) in selected.into_iter().zip(sizes) {
        let mut encoded = vec![0; size];
        encode_data_into_with_limits(value, limits.data, &mut encoded)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        values.push(encoded);
    }
    Ok(values)
}
fn count_nodes(value: BorrowedData<'_>, nodes: &mut usize, maximum: usize) -> Result<(), i32> {
    if *nodes >= maximum {
        return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
    }
    *nodes += 1;
    if let BorrowedData::Array(children) | BorrowedData::Structure(children) = value {
        if children.len() > maximum - *nodes {
            return Err(OPENIEC61850_STATUS_MALFORMED_INPUT);
        }
        for child in children.iter() {
            count_nodes(child, nodes, maximum)?;
        }
    }
    Ok(())
}
unsafe fn scalar_output<T>(
    owner: *mut OpenIec61850ProjectedValues,
    out: *mut T,
) -> Result<(), i32> {
    if out.is_null()
        || !out.is_aligned()
        || crate::ranges_overlap(
            owner.cast(),
            std::mem::size_of::<OpenIec61850ProjectedValues>(),
            out.cast(),
            std::mem::size_of::<T>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(())
}
/// Copy selected output count. Output is unchanged on failure.
/// # Safety
/// Exclusive live result handle and aligned writable output disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_projected_values_count(
    values: *mut OpenIec61850ProjectedValues,
    out: *mut usize,
) -> i32 {
    boundary(|| {
        unsafe { scalar_output(values, out)? };
        let count = unsafe { handle(values)? }.values.len();
        unsafe {
            out.write(count);
        };
        Ok(())
    })
}
/// Inspect one selected value without exporting pointers. All fields are copied scalars.
/// # Safety
/// Exclusive live results, aligned writable disjoint output; index in selected-row order.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_projected_values_get(
    values: *mut OpenIec61850ProjectedValues,
    index: usize,
    out: *mut OpenIec61850ProjectedValue,
) -> i32 {
    boundary(|| {
        unsafe { scalar_output(values, out)? };
        let bytes = unsafe { handle(values)? }
            .values
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let metadata = metadata(bytes)?;
        unsafe {
            out.write(metadata);
        };
        Ok(())
    })
}
fn metadata(bytes: &[u8]) -> Result<OpenIec61850ProjectedValue, i32> {
    let value = decode_data_borrowed_with_limits(bytes, InputProjectionLimits::default().data)
        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
    let (tlv, _) =
        openiec61850_ber::decode_tlv(bytes).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
    let mut result = OpenIec61850ProjectedValue {
        kind: tlv.tag.number,
        encoded_octets: bytes.len(),
        content_octets: tlv.value.len(),
        ..OpenIec61850ProjectedValue::default()
    };
    match value {
        BorrowedData::Array(children) | BorrowedData::Structure(children) => {
            result.children = children.len();
        }
        BorrowedData::Boolean(value) => result.unsigned_value = u64::from(value),
        BorrowedData::Integer(value) | BorrowedData::Bcd(value) => result.integer = value,
        BorrowedData::Unsigned(value) => result.unsigned_value = value,
        BorrowedData::BitString(value) | BorrowedData::BooleanArray(value) => {
            result.bits = value.bytes.len() * 8 - usize::from(value.unused_bits);
        }
        BorrowedData::FloatingPoint(bytes) => {
            if bytes.len() == 5 && bytes[0] == 8 {
                result.bits = 32;
                result.float_bits = u64::from(u32::from_be_bytes(
                    bytes[1..]
                        .try_into()
                        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
                ));
            } else if bytes.len() == 9 && bytes[0] == 11 {
                result.bits = 64;
                result.float_bits = u64::from_be_bytes(
                    bytes[1..]
                        .try_into()
                        .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
                );
            }
        }
        _ => {}
    }
    Ok(result)
}
/// Copy one selected value: field=0 complete canonical Data TLV,1 exact BER contents.
/// BUFFER_TOO_SMALL writes only required; retry preserves the result. No NUL is appended.
/// # Safety
/// Exclusive result handle; initialized writable buffer/required extents mutually disjoint
/// and disjoint from the handle/all owned storage. Failure leaves buffer unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_projected_values_copy(
    values: *mut OpenIec61850ProjectedValues,
    index: usize,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let encoded = unsafe { handle(values)? }
            .values
            .get(index)
            .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let bytes = match field {
            0 => encoded.as_slice(),
            1 => {
                openiec61850_ber::decode_tlv(encoded)
                    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?
                    .0
                    .value
            }
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe { copy_result(values, bytes, buffer, capacity, required) }
    })
}
/// Destroy detached results; NULL is harmless.
/// # Safety
/// NULL or exclusive unique live handle, destroyed exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_projected_values_destroy(
    values: *mut OpenIec61850ProjectedValues,
) {
    if !values.is_null() && values.is_aligned() {
        unsafe {
            drop(Box::from_raw(values));
        }
    }
}
