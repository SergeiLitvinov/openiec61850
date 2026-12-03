//! Explicit fixed-width SV sample layouts. IEC 61850-9-2 Ed.2.1; PROVISIONAL.
//! Width/byte order are declared by the application profile, never guessed from payload size.
use core::fmt;
/// Supported fixed-width sample representation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleType {
    /// Signed 8-bit integer.
    I8,
    /// Signed 16-bit network-order integer.
    I16,
    /// Signed 32-bit network-order integer.
    I32,
    /// Signed 64-bit network-order integer.
    I64,
    /// Unsigned 8-bit integer.
    U8,
    /// Unsigned 16-bit network-order integer.
    U16,
    /// Unsigned 32-bit network-order integer.
    U32,
    /// IEEE binary32 in network order.
    F32,
    /// IEEE binary64 in network order.
    F64,
    /// Profile-declared four-octet quality field, preserved without guessing reserved bits.
    Quality,
    /// Eight-octet IEC UTC time, including clock quality.
    UtcTime,
    /// Unsigned 64-bit network-order integer for explicitly configured layouts.
    U64,
    /// Signed 24-bit network-order integer for explicitly configured layouts.
    I24,
    /// Unsigned 24-bit network-order integer for explicitly configured layouts.
    U24,
}
impl SampleType {
    /// Fixed sample width.
    pub const fn width(self) -> usize {
        match self {
            Self::I8 | Self::U8 => 1,
            Self::I16 | Self::U16 => 2,
            Self::I24 | Self::U24 => 3,
            Self::I32 | Self::U32 | Self::F32 | Self::Quality => 4,
            Self::I64 | Self::U64 | Self::F64 | Self::UtcTime => 8,
        }
    }
}
/// Checked caller-owned sample layout. No allocation or type guessing.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedSampleLayout<'a> {
    fields: &'a [SampleType],
    offsets: Option<&'a [usize]>,
    bytes: usize,
}
/// Invalid or excessive layout/payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LayoutError;
impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid SV sample layout or length")
    }
}
impl core::error::Error for LayoutError {}
impl<'a> BorrowedSampleLayout<'a> {
    /// Borrow a bounded explicit layout.
    /// # Errors
    /// Empty layout, more than 1024 fields, overflow or total beyond the caller byte limit.
    pub const fn new(fields: &'a [SampleType], maximum_bytes: usize) -> Result<Self, LayoutError> {
        if fields.is_empty() || fields.len() > 1024 {
            return Err(LayoutError);
        }
        // At most 1024 fields of at most eight octets each.
        let mut bytes = 0;
        let mut index = 0;
        while index < fields.len() {
            bytes += fields[index].width();
            index += 1;
        }
        if bytes > maximum_bytes {
            return Err(LayoutError);
        }
        Ok(Self {
            fields,
            offsets: None,
            bytes,
        })
    }
    /// Prepare one caller-owned offset per field for constant-time field access.
    /// The unused tail of `offsets` is left untouched.
    /// # Errors
    /// Invalid layout or insufficient offset storage. Failure leaves all offsets unchanged.
    pub fn new_indexed(
        fields: &'a [SampleType],
        maximum_bytes: usize,
        offsets: &'a mut [usize],
    ) -> Result<Self, LayoutError> {
        let mut layout = Self::new(fields, maximum_bytes)?;
        let index = offsets.get_mut(..fields.len()).ok_or(LayoutError)?;
        for (slot, offset) in index.iter_mut().zip(field_offsets(fields)) {
            *slot = offset;
        }
        layout.offsets = Some(index);
        Ok(layout)
    }
    fn field_start(&self, index: usize) -> usize {
        self.offsets.map_or_else(
            || self.fields[..index].iter().map(|v| v.width()).sum(),
            |offsets| offsets[index],
        )
    }
    /// Required sample octets.
    pub const fn byte_len(&self) -> usize {
        self.bytes
    }
    /// Declared field types in wire order.
    pub fn fields(&self) -> &[SampleType] {
        self.fields
    }
    /// Borrow a field without allocation; wrong total length or index returns None.
    pub fn field<'s>(&self, sample: &'s [u8], index: usize) -> Option<&'s [u8]> {
        if sample.len() != self.bytes {
            return None;
        }
        let kind = self.fields.get(index)?;
        let start = self.field_start(index);
        sample.get(start..start + kind.width())
    }
    /// Replace exactly one pre-encoded field in a complete caller-owned sample.
    /// # Errors
    /// Wrong sample/field length or unknown field; failure preserves output.
    pub fn write_field(
        &self,
        sample: &mut [u8],
        index: usize,
        value: &[u8],
    ) -> Result<(), LayoutError> {
        let kind = self.fields.get(index).ok_or(LayoutError)?;
        if sample.len() != self.bytes || value.len() != kind.width() {
            return Err(LayoutError);
        }
        let start = self.field_start(index);
        sample[start..start + value.len()].copy_from_slice(value);
        Ok(())
    }
}

fn field_offsets(fields: &[SampleType]) -> impl Iterator<Item = usize> + '_ {
    fields.iter().scan(0, |offset, kind| {
        let start = *offset;
        *offset += kind.width();
        Some(start)
    })
}

/// Exact decoded sample contents, preserving float bit patterns and quality/clock bits.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SampleValue {
    /// Signed network-order integer.
    Signed(i64),
    /// Unsigned network-order integer.
    Unsigned(u64),
    /// IEEE binary32 bits, including NaN payloads.
    Float32(u32),
    /// IEEE binary64 bits, including NaN payloads.
    Float64(u64),
    /// Raw quality word; interpretation requires an explicitly selected application profile.
    Quality(u32),
    /// Exact IEC UTC bytes.
    UtcTime([u8; 8]),
}
/// Exact ratio for a caller-declared integer sample field. Both directions
/// preserve the input's signedness and require an integral result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampleIntegerScale {
    /// Signed numerator. Zero is valid for forward conversion only.
    pub numerator: i64,
    /// Positive denominator.
    pub denominator: core::num::NonZeroU64,
}

impl SampleIntegerScale {
    /// Convert a raw value into the scaled integer.
    /// # Errors
    /// Non-integer input, fractional result or integer overflow.
    pub fn apply(self, raw: SampleValue) -> Result<SampleValue, &'static str> {
        self.convert(raw, self.numerator.unsigned_abs(), self.denominator.get())
    }

    /// Recover the exact raw integer before encoding a field. The layout
    /// writer additionally enforces the field's configured wire width.
    /// # Errors
    /// A zero numerator has no unique inverse. Inexact or out-of-range results fail.
    pub fn unapply(self, scaled: SampleValue) -> Result<SampleValue, &'static str> {
        if self.numerator == 0 {
            return Err("sample projection zero scale has no inverse");
        }
        self.convert(
            scaled,
            self.denominator.get(),
            self.numerator.unsigned_abs(),
        )
    }

    #[allow(clippy::cast_possible_wrap, reason = "Bounded signed range")]
    fn convert(
        self,
        value: SampleValue,
        multiplier: u64,
        divisor: u64,
    ) -> Result<SampleValue, &'static str> {
        let magnitude = match value {
            SampleValue::Signed(v) => v.unsigned_abs(),
            SampleValue::Unsigned(v) => v,
            _ => return Err("sample projection integer scaling requires an integer value"),
        };
        let product = u128::from(magnitude) * u128::from(multiplier);
        let divisor = u128::from(divisor);
        if product % divisor != 0 {
            return Err("sample projection fractional integer scale result");
        }
        let magnitude = product / divisor;
        let negative = magnitude != 0
            && (matches!(value, SampleValue::Signed(v) if v < 0) != (self.numerator < 0));
        if matches!(value, SampleValue::Unsigned(_)) {
            return u64::try_from(magnitude)
                .ok()
                .filter(|_| !negative)
                .map(SampleValue::Unsigned)
                .ok_or("sample projection unsigned scale overflow");
        }
        // Signed inputs times a u64 have magnitude strictly below 2^127.
        let signed = magnitude as i128;
        i64::try_from(if negative { -signed } else { signed })
            .map(SampleValue::Signed)
            .map_err(|_| "sample projection signed scale overflow")
    }
}

impl BorrowedSampleLayout<'_> {
    /// Decode a full sample in layout order into exactly one slot per field.
    /// The decode is linear in the number of fields and needs no offset index or allocation.
    /// # Errors
    /// Wrong input length or output slot count leaves the output unchanged.
    pub fn read_values(
        &self,
        sample: &[u8],
        output: &mut [SampleValue],
    ) -> Result<(), LayoutError> {
        read_values(self.fields, self.bytes, sample, output)
    }
    /// Read a complete sample in engineering units, with one optional ratio per field.
    /// Fields without a ratio retain their raw representation.
    /// # Errors
    /// Invalid lengths, fractional results, overflow or scaling a non-integer
    /// field leave every output slot unchanged.
    pub fn read_scaled_values(
        &self,
        sample: &[u8],
        output: &mut [SampleValue],
        scales: &[Option<SampleIntegerScale>],
    ) -> Result<(), LayoutError> {
        read_scaled_values(self.fields(), self.byte_len(), sample, output, scales)
    }
    /// Encode every field in layout order, without allocation or partial writes.
    /// # Errors
    /// Incorrect buffer length, field count, type or numeric range leaves the sample unchanged.
    pub fn write_values(
        &self,
        sample: &mut [u8],
        values: &[SampleValue],
    ) -> Result<(), LayoutError> {
        write_values(self.fields, self.bytes, sample, values)
    }
    /// Publish a complete sample using one optional integer ratio per field.
    /// Scaled fields are converted back to wire units. Other values retain
    /// their exact representation, including quality words and IEEE bits.
    /// # Errors
    /// Invalid counts, widths, ratios or types leave the entire payload unchanged.
    pub fn write_scaled_values(
        &self,
        sample: &mut [u8],
        values: &[SampleValue],
        scales: &[Option<SampleIntegerScale>],
    ) -> Result<(), LayoutError> {
        write_scaled_values(self.fields(), self.byte_len(), sample, values, scales)
    }
    /// Encode a typed field without allocating. A type, width or range mismatch leaves the sample unchanged.
    /// # Errors
    /// Wrong sample length, absent field, mismatched variant or unrepresentable value.
    pub fn write_value(
        &self,
        sample: &mut [u8],
        index: usize,
        value: SampleValue,
    ) -> Result<(), LayoutError> {
        let kind = *self.fields.get(index).ok_or(LayoutError)?;
        let bytes = encode_field(kind, value)?;
        self.write_field(sample, index, &bytes[8 - kind.width()..])
    }
    /// Decode one field according to the configured schema; never infer type from payload length.
    /// # Errors
    /// Wrong sample length or absent field.
    pub fn value(&self, sample: &[u8], index: usize) -> Result<SampleValue, LayoutError> {
        let bytes = self.field(sample, index).ok_or(LayoutError)?;
        let kind = *self.fields.get(index).ok_or(LayoutError)?;
        decode_field(kind, bytes)
    }
}

fn read_values(
    fields: &[SampleType],
    size: usize,
    mut sample: &[u8],
    output: &mut [SampleValue],
) -> Result<(), LayoutError> {
    if sample.len() != size || output.len() != fields.len() {
        return Err(LayoutError);
    }
    for (&kind, value) in fields.iter().zip(output) {
        let (bytes, remainder) = sample.split_at(kind.width());
        *value = decode_field(kind, bytes).expect("exact field width from checked layout");
        sample = remainder;
    }
    Ok(())
}

fn read_scaled_values(
    fields: &[SampleType],
    size: usize,
    sample: &[u8],
    output: &mut [SampleValue],
    scales: &[Option<SampleIntegerScale>],
) -> Result<(), LayoutError> {
    if sample.len() != size || output.len() != fields.len() || scales.len() != fields.len() {
        return Err(LayoutError);
    }
    let entries = || fields.iter().zip(scales).zip(field_offsets(fields));
    let read = |kind: SampleType, start: usize, scale: Option<SampleIntegerScale>| {
        let raw = decode_field(kind, &sample[start..start + kind.width()])?;
        match scale {
            Some(scale) => scale.apply(raw).map_err(|_| LayoutError),
            None => Ok(raw),
        }
    };
    // Exact lengths guarantee raw fields decode. Only scaled fields can still fail.
    for ((&kind, &scale), start) in entries() {
        if scale.is_some() {
            read(kind, start, scale)?;
        }
    }
    for (((&kind, &scale), start), slot) in entries().zip(output) {
        *slot = read(kind, start, scale).expect("validated sample and scaling");
    }
    Ok(())
}

fn write_values(
    fields: &[SampleType],
    size: usize,
    sample: &mut [u8],
    values: &[SampleValue],
) -> Result<(), LayoutError> {
    write_mapped_values(fields, size, sample, values, |_, value| Ok(value))
}

fn write_scaled_values(
    fields: &[SampleType],
    size: usize,
    sample: &mut [u8],
    values: &[SampleValue],
    scales: &[Option<SampleIntegerScale>],
) -> Result<(), LayoutError> {
    if scales.len() != values.len() {
        return Err(LayoutError);
    }
    write_mapped_values(fields, size, sample, values, |index, value| {
        match scales[index] {
            Some(scale) => scale.unapply(value).map_err(|_| LayoutError),
            None => Ok(value),
        }
    })
}

fn write_mapped_values(
    fields: &[SampleType],
    size: usize,
    sample: &mut [u8],
    values: &[SampleValue],
    convert: impl Fn(usize, SampleValue) -> Result<SampleValue, LayoutError>,
) -> Result<(), LayoutError> {
    if sample.len() != size || values.len() != fields.len() {
        return Err(LayoutError);
    }
    let entries = || {
        fields
            .iter()
            .copied()
            .zip(values.iter().copied())
            .enumerate()
    };
    for (index, (kind, value)) in entries() {
        encode_field(kind, convert(index, value)?)?;
    }
    let mut offset = 0;
    for (index, (kind, value)) in entries() {
        let width = kind.width();
        let raw = convert(index, value).expect("conversion checked before any write");
        let bytes = encode_field(kind, raw).expect("field checked before any write");
        sample[offset..offset + width].copy_from_slice(&bytes[8 - width..]);
        offset += width;
    }
    Ok(())
}

impl SampleType {
    /// Encode one typed field. The last `self.width()` bytes are the wire representation.
    /// # Errors
    /// The value has the wrong variant or is out of range for this field.
    pub fn encode_value(self, value: SampleValue) -> Result<[u8; 8], LayoutError> {
        encode_field(self, value)
    }

    /// Decode exactly one field of this type, preserving the raw bit pattern.
    /// # Errors
    /// The input length differs from the declared field width.
    pub fn decode_value(self, bytes: &[u8]) -> Result<SampleValue, LayoutError> {
        if bytes.len() != self.width() {
            return Err(LayoutError);
        }
        decode_field(self, bytes)
    }
}

fn encode_field(kind: SampleType, value: SampleValue) -> Result<[u8; 8], LayoutError> {
    use SampleType as T;
    use SampleValue as V;
    let bits = kind.width() * 8;
    Ok(match (kind, value) {
        (T::I8 | T::I16 | T::I24 | T::I32 | T::I64, V::Signed(value)) => {
            let shift = 64 - bits;
            if (value << shift) >> shift != value {
                return Err(LayoutError);
            }
            value.to_be_bytes()
        }
        (T::U8 | T::U16 | T::U24 | T::U32 | T::U64, V::Unsigned(value)) => {
            if value > u64::MAX >> (64 - bits) {
                return Err(LayoutError);
            }
            value.to_be_bytes()
        }
        (T::F32, V::Float32(bits)) | (T::Quality, V::Quality(bits)) => {
            u64::from(bits).to_be_bytes()
        }
        (T::F64, V::Float64(bits)) => bits.to_be_bytes(),
        (T::UtcTime, V::UtcTime(bytes)) => bytes,
        _ => return Err(LayoutError),
    })
}

fn decode_field(kind: SampleType, bytes: &[u8]) -> Result<SampleValue, LayoutError> {
    Ok(match kind {
        SampleType::I8 => SampleValue::Signed(i64::from(i8::from_be_bytes([bytes[0]]))),
        SampleType::I16 => SampleValue::Signed(i64::from(i16::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        ))),
        SampleType::I24 => {
            let word = i32::from_be_bytes([bytes[0], bytes[1], bytes[2], 0]);
            SampleValue::Signed(i64::from(word >> 8))
        }
        SampleType::I32 => SampleValue::Signed(i64::from(i32::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        ))),
        SampleType::I64 => SampleValue::Signed(i64::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        )),
        SampleType::U8 => SampleValue::Unsigned(u64::from(bytes[0])),
        SampleType::U16 => SampleValue::Unsigned(u64::from(u16::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        ))),
        SampleType::U24 => SampleValue::Unsigned(u64::from(u32::from_be_bytes([
            0, bytes[0], bytes[1], bytes[2],
        ]))),
        SampleType::U32 => SampleValue::Unsigned(u64::from(u32::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        ))),
        SampleType::U64 => SampleValue::Unsigned(u64::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        )),
        SampleType::F32 => SampleValue::Float32(u32::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        )),
        SampleType::F64 => SampleValue::Float64(u64::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        )),
        SampleType::Quality => SampleValue::Quality(u32::from_be_bytes(
            bytes.try_into().map_err(|_| LayoutError)?,
        )),
        SampleType::UtcTime => SampleValue::UtcTime(bytes.try_into().map_err(|_| LayoutError)?),
    })
}

/// Checked owned sample layout. Allocation and indexing happen at configuration only.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct SampleLayout {
    fields: alloc::vec::Vec<SampleType>,
    offsets: alloc::vec::Vec<usize>,
    bytes: usize,
}
#[cfg(feature = "alloc")]
impl SampleLayout {
    /// Decode a full sample in layout order into exactly one slot per field.
    /// # Errors
    /// Wrong input length or output slot count leaves the output unchanged.
    pub fn read_values(
        &self,
        sample: &[u8],
        output: &mut [SampleValue],
    ) -> Result<(), LayoutError> {
        read_values(&self.fields, self.bytes, sample, output)
    }
    /// Read a complete sample in engineering units, with one optional ratio per field.
    /// Fields without a ratio retain their raw representation.
    /// # Errors
    /// Invalid lengths, fractional results, overflow or scaling a non-integer
    /// field leave every output slot unchanged.
    pub fn read_scaled_values(
        &self,
        sample: &[u8],
        output: &mut [SampleValue],
        scales: &[Option<SampleIntegerScale>],
    ) -> Result<(), LayoutError> {
        read_scaled_values(self.fields(), self.byte_len(), sample, output, scales)
    }
    /// Encode every field in layout order, without allocation or partial writes.
    /// # Errors
    /// Incorrect buffer length, field count, type or numeric range leaves the sample unchanged.
    pub fn write_values(
        &self,
        sample: &mut [u8],
        values: &[SampleValue],
    ) -> Result<(), LayoutError> {
        write_values(&self.fields, self.bytes, sample, values)
    }
    /// Publish a complete sample using one optional integer ratio per field.
    /// Scaled fields are converted back to wire units. Other values retain
    /// their exact representation, including quality words and IEEE bits.
    /// # Errors
    /// Invalid counts, widths, ratios or types leave the entire payload unchanged.
    pub fn write_scaled_values(
        &self,
        sample: &mut [u8],
        values: &[SampleValue],
        scales: &[Option<SampleIntegerScale>],
    ) -> Result<(), LayoutError> {
        write_scaled_values(self.fields(), self.byte_len(), sample, values, scales)
    }
    /// Encode a typed field using the configured format and numeric width.
    /// # Errors
    /// Wrong sample length, absent field, mismatched variant or unrepresentable value.
    /// Failure leaves the sample unchanged.
    pub fn write_value(
        &self,
        sample: &mut [u8],
        index: usize,
        value: SampleValue,
    ) -> Result<(), LayoutError> {
        let kind = *self.fields.get(index).ok_or(LayoutError)?;
        let bytes = encode_field(kind, value)?;
        self.write_field(sample, index, &bytes[8 - kind.width()..])
    }
    /// Copy a bounded explicit layout.
    /// # Errors
    /// Empty/excessive layout or byte bound exceeded.
    pub fn new(fields: &[SampleType], maximum_bytes: usize) -> Result<Self, LayoutError> {
        let layout = BorrowedSampleLayout::new(fields, maximum_bytes)?;
        let offsets = field_offsets(fields).collect();
        Ok(Self {
            fields: fields.to_vec(),
            offsets,
            bytes: layout.byte_len(),
        })
    }
    fn field_range(&self, length: usize, index: usize) -> Option<core::ops::Range<usize>> {
        if length != self.bytes {
            return None;
        }
        let start = *self.offsets.get(index)?;
        Some(start..start + self.fields[index].width())
    }
    /// Required sample octets.
    pub const fn byte_len(&self) -> usize {
        self.bytes
    }
    /// Declared field types in wire order.
    pub fn fields(&self) -> &[SampleType] {
        &self.fields
    }
    /// Borrow an exact field; rejects wrong total length or absent index.
    pub fn field<'a>(&self, sample: &'a [u8], index: usize) -> Option<&'a [u8]> {
        sample.get(self.field_range(sample.len(), index)?)
    }
    /// Replace one pre-encoded field; errors preserve all bytes.
    /// # Errors
    /// Wrong sample/field length or absent index.
    pub fn write_field(
        &self,
        sample: &mut [u8],
        index: usize,
        value: &[u8],
    ) -> Result<(), LayoutError> {
        let range = self.field_range(sample.len(), index).ok_or(LayoutError)?;
        if range.len() != value.len() {
            return Err(LayoutError);
        }
        sample[range].copy_from_slice(value);
        Ok(())
    }
    /// Decode according to the explicit schema, preserving float and quality bits.
    /// # Errors
    /// Wrong sample length or absent index.
    pub fn value(&self, sample: &[u8], index: usize) -> Result<SampleValue, LayoutError> {
        let bytes = self.field(sample, index).ok_or(LayoutError)?;
        decode_field(self.fields[index], bytes)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scaled_publication_checks_the_last_field_before_writing() {
        let fields = [SampleType::I24, SampleType::Quality, SampleType::U8];
        let layout = BorrowedSampleLayout::new(&fields, 8).unwrap();
        let scale = SampleIntegerScale {
            numerator: -3,
            denominator: core::num::NonZeroU64::new(2).unwrap(),
        };
        let positive = SampleIntegerScale {
            numerator: 4,
            ..scale
        };
        let scales = [Some(scale), None, Some(positive)];
        let mut values = [
            SampleValue::Signed(6),
            SampleValue::Quality(0xdead_beef),
            SampleValue::Unsigned(510),
        ];
        let mut sample = [0; 8];
        layout
            .write_scaled_values(&mut sample, &values, &scales)
            .unwrap();
        let wire = [0xff, 0xff, 0xfc, 0xde, 0xad, 0xbe, 0xef, 0xff];
        assert_eq!(sample, wire);
        values[0] = SampleValue::Signed(0);
        for invalid in [511, 512] {
            values[2] = SampleValue::Unsigned(invalid);
            assert!(
                layout
                    .write_scaled_values(&mut sample, &values, &scales)
                    .is_err()
            );
            assert_eq!(sample, wire);
        }
    }
    #[test]
    fn scaled_read_preserves_last_good_sample_on_rejection() {
        let fields = [SampleType::Quality, SampleType::I16];
        let layout = BorrowedSampleLayout::new(&fields, 6).unwrap();
        let scale = Some(SampleIntegerScale {
            numerator: -3,
            denominator: core::num::NonZeroU64::new(2).unwrap(),
        });
        let scales = [None, scale];
        let mut output = [SampleValue::Signed(0); 2];
        let good = [0xde, 0xad, 0xbe, 0xef, 0xff, 0xfc];
        layout
            .read_scaled_values(&good, &mut output, &scales)
            .unwrap();
        let expected = [SampleValue::Quality(0xdead_beef), SampleValue::Signed(6)];
        assert_eq!(output, expected);
        let bad = [0, 0, 0, 0, 0, 1];
        for (sample, ratios) in [
            (&bad[..], &scales[..]),
            (&good[..5], &scales[..]),
            (&good[..], &scales[..1]),
            (&good[..], &[scale, None][..]),
        ] {
            assert!(
                layout
                    .read_scaled_values(sample, &mut output, ratios)
                    .is_err()
            );
            assert_eq!(output, expected);
        }
        #[cfg(feature = "alloc")]
        {
            output.fill(SampleValue::Unsigned(0));
            SampleLayout::new(&fields, 6)
                .unwrap()
                .read_scaled_values(&good, &mut output, &scales)
                .unwrap();
            assert_eq!(output, expected);
        }
    }
    #[test]
    fn integer_scale_round_trips_extremes_and_refuses_ambiguous_inverse() {
        use SampleValue::{Signed, Unsigned};
        let ratio = |numerator, denominator| SampleIntegerScale {
            numerator,
            denominator: core::num::NonZeroU64::new(denominator).unwrap(),
        };
        for (scale, raw, scaled) in [
            (ratio(-3, 2), Signed(-4), Signed(6)),
            (ratio(1, 1), Signed(i64::MIN), Signed(i64::MIN)),
            (ratio(i64::MIN, 1), Signed(1), Signed(i64::MIN)),
            (ratio(1, u64::MAX), Unsigned(u64::MAX), Unsigned(1)),
            (
                ratio(i64::MAX, u64::MAX),
                Unsigned(u64::MAX),
                Unsigned(i64::MAX as u64),
            ),
            (ratio(-1, 1), Unsigned(0), Unsigned(0)),
        ] {
            assert_eq!(scale.apply(raw), Ok(scaled));
            assert_eq!(scale.unapply(scaled), Ok(raw));
        }
        assert_eq!(ratio(0, 3).apply(Signed(-4)), Ok(Signed(0)));
        assert!(ratio(0, 3).unapply(Signed(0)).is_err());
        assert!(ratio(2, 3).unapply(Signed(1)).is_err());
        assert!(ratio(-1, 1).apply(Signed(i64::MIN)).is_err());
        assert!(ratio(-1, 1).apply(Unsigned(1)).is_err());
        assert!(ratio(1, u64::MAX).unapply(Unsigned(u64::MAX)).is_err());
        assert!(ratio(1, 1).unapply(SampleValue::Quality(1)).is_err());
    }
    #[test]
    fn typed_writes_preserve_exact_bits_and_refuse_overflow_atomically() {
        let types = [
            SampleType::I24,
            SampleType::U24,
            SampleType::F32,
            SampleType::F64,
            SampleType::Quality,
            SampleType::UtcTime,
            SampleType::I64,
            SampleType::U64,
        ];
        let layout = BorrowedSampleLayout::new(&types, 46).unwrap();
        let mut bytes = [0; 46];
        let values = [
            SampleValue::Signed(-8_388_608),
            SampleValue::Unsigned(16_777_215),
            SampleValue::Float32(0x7fc0_1234),
            SampleValue::Float64(0xfff8_1234_5678_9abc),
            SampleValue::Quality(0xff00_abcd),
            SampleValue::UtcTime([1, 2, 3, 4, 5, 6, 7, 8]),
            SampleValue::Signed(i64::MIN),
            SampleValue::Unsigned(u64::MAX),
        ];
        for (index, value) in values.into_iter().enumerate() {
            layout.write_value(&mut bytes, index, value).unwrap();
            assert_eq!(layout.value(&bytes, index), Ok(value));
        }
        assert_eq!(&bytes[..6], &[0x80, 0, 0, 0xff, 0xff, 0xff]);
        let original = bytes;
        let mut bulk = [0xa5; 46];
        let mut invalid = values;
        invalid[7] = SampleValue::Signed(0);
        assert!(layout.write_values(&mut bulk, &invalid).is_err());
        assert!(layout.write_values(&mut bulk, &values[..7]).is_err());
        assert!(layout.write_values(&mut bulk[..45], &values).is_err());
        assert_eq!(bulk, [0xa5; 46]);
        layout.write_values(&mut bulk, &values).unwrap();
        assert_eq!(bulk, original);
        let sentinel = SampleValue::Unsigned(42);
        let mut readback = [sentinel; 8];
        assert!(layout.read_values(&bulk[..45], &mut readback).is_err());
        assert!(layout.read_values(&bulk, &mut readback[..7]).is_err());
        assert_eq!(readback, [sentinel; 8]);
        layout.read_values(&bulk, &mut readback).unwrap();
        assert_eq!(readback, values);
        for (index, value) in [
            (0, SampleValue::Signed(8_388_608)),
            (0, SampleValue::Signed(-8_388_609)),
            (1, SampleValue::Unsigned(16_777_216)),
            (1, SampleValue::Signed(0)),
            (2, SampleValue::Quality(0)),
        ] {
            assert!(layout.write_value(&mut bytes, index, value).is_err());
            assert_eq!(bytes, original);
        }
        #[cfg(feature = "alloc")]
        {
            let owned = SampleLayout::new(&types, bytes.len()).unwrap();
            let mut sample = [0; 46];
            for (index, value) in values.into_iter().enumerate() {
                owned.write_value(&mut sample, index, value).unwrap();
            }
            assert_eq!(sample, original);
            sample.fill(0xa5);
            assert!(owned.write_values(&mut sample, &invalid).is_err());
            assert_eq!(sample, [0xa5; 46]);
            owned.write_values(&mut sample, &values).unwrap();
            assert_eq!(sample, original);
            readback.fill(sentinel);
            owned.read_values(&sample, &mut readback).unwrap();
            assert_eq!(readback, values);
        }
    }
    #[test]
    fn caller_index_is_bounded_and_matches_unindexed_layout() {
        let kinds = [SampleType::I24, SampleType::U64, SampleType::U8];
        let mut storage = [usize::MAX; 4];
        assert!(BorrowedSampleLayout::new_indexed(&kinds, 11, &mut storage).is_err());
        assert!(BorrowedSampleLayout::new_indexed(&kinds, 12, &mut storage[..2]).is_err());
        assert_eq!(storage, [usize::MAX; 4]);
        let indexed = BorrowedSampleLayout::new_indexed(&kinds, 12, &mut storage).unwrap();
        let plain = BorrowedSampleLayout::new(&kinds, 12).unwrap();
        let mut sample = [0; 12];
        indexed
            .write_field(&mut sample, 1, &u64::MAX.to_be_bytes())
            .unwrap();
        indexed.write_field(&mut sample, 2, &[42]).unwrap();
        for field in 0..kinds.len() {
            assert_eq!(indexed.value(&sample, field), plain.value(&sample, field));
        }
        assert_eq!(
            indexed.value(&sample, 1),
            Ok(SampleValue::Unsigned(u64::MAX))
        );
        assert_eq!(indexed.value(&sample, 2), Ok(SampleValue::Unsigned(42)));
        assert_eq!(storage, [0, 3, 11, usize::MAX]);
    }
    #[cfg(feature = "alloc")]
    #[test]
    fn indexed_owned_layout_matches_borrowed_layout_for_all_fields() {
        let kinds = [
            SampleType::I24,
            SampleType::U64,
            SampleType::U8,
            SampleType::Quality,
        ];
        let fields = alloc::vec::Vec::from_iter(kinds.into_iter().cycle().take(1024));
        let owned = SampleLayout::new(&fields, 8192).unwrap();
        let borrowed = BorrowedSampleLayout::new(&fields, 8192).unwrap();
        let mut sample = alloc::vec![0; owned.byte_len()];
        for (index, kind) in fields.iter().enumerate().rev() {
            let bytes = [u8::try_from(index % 251).unwrap(); 8];
            owned
                .write_field(&mut sample, index, &bytes[..kind.width()])
                .unwrap();
        }
        for index in 0..fields.len() {
            assert_eq!(owned.field(&sample, index), borrowed.field(&sample, index));
            assert_eq!(owned.value(&sample, index), borrowed.value(&sample, index));
        }
        let original = sample.clone();
        assert!(owned.write_field(&mut sample, 1023, &[0; 3]).is_err());
        assert_eq!(sample, original);
        assert!(owned.field(&sample, 1024).is_none());
    }
    #[test]
    fn caller_owned_layout_preserves_exact_network_fields_and_failed_writes() {
        let fields = [
            SampleType::I16,
            SampleType::F32,
            SampleType::Quality,
            SampleType::UtcTime,
        ];
        let layout = BorrowedSampleLayout::new(&fields, 18).unwrap();
        let mut sample = [0; 18];
        layout
            .write_field(&mut sample, 0, &(-3i16).to_be_bytes())
            .unwrap();
        layout
            .write_field(&mut sample, 1, &0x7fc0_1234u32.to_be_bytes())
            .unwrap();
        layout
            .write_field(&mut sample, 2, &0xf012_3456u32.to_be_bytes())
            .unwrap();
        let timestamp = [1, 2, 3, 4, 5, 6, 7, 8];
        layout.write_field(&mut sample, 3, &timestamp).unwrap();
        assert_eq!(layout.value(&sample, 0), Ok(SampleValue::Signed(-3)));
        assert_eq!(
            layout.value(&sample, 1),
            Ok(SampleValue::Float32(0x7fc0_1234))
        );
        assert_eq!(
            layout.value(&sample, 2),
            Ok(SampleValue::Quality(0xf012_3456))
        );
        assert_eq!(
            layout.value(&sample, 3),
            Ok(SampleValue::UtcTime(timestamp))
        );
        let previous = sample;
        assert!(layout.write_field(&mut sample, 1, &[0; 3]).is_err());
        assert!(layout.write_field(&mut sample, 4, &[0]).is_err());
        assert_eq!(sample, previous);
        assert!(layout.write_field(&mut sample[..17], 0, &[0; 2]).is_err());
        assert_eq!(sample, previous);
        assert_eq!(layout.field(&sample[..17], 0), None);
        assert!(BorrowedSampleLayout::new(&fields, 17).is_err());
        assert!(BorrowedSampleLayout::new(&[], 100).is_err());
        assert!(BorrowedSampleLayout::new(&[SampleType::U8; 1025], 2000).is_err());
    }
}
