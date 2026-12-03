//! Shared bounded DATA/PDV/provider-abort codecs over borrowed BER primitives.
use super::{
    ABORT_REASON, ARBITRARY, DecodeLimits, EVENT_IDENTIFIER, FULLY_ENCODED_DATA, OCTET_ALIGNED,
    PresentationData, PresentationError, PresentationValue, ProviderAbort, SIMPLY_ENCODED_DATA,
    SINGLE_ASN1_TYPE, UNIVERSAL_INTEGER, UNIVERSAL_OBJECT_IDENTIFIER, UNIVERSAL_SEQUENCE,
    decode_i64, decode_tlv, enforce_limit, enforce_pdu_limit, expect_tag,
};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{error::Error, fmt};
use openiec61850_ber::{
    ObjectIdentifierRef, SliceEncodeError, Tag, encode_i64_into, encode_identifier_into,
    encode_length_into, encode_tlv_into, encoded_i64_len, encoded_tlv_len,
};

/// Borrowed explicit OID and presentation value, without collection allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BorrowedPresentationDataValue<'a> {
    /// Optional transfer syntax, borrowing arcs or BER contents.
    pub transfer_syntax: Option<ObjectIdentifierRef<'a>>,
    /// Positive context identifier.
    pub context_identifier: i64,
    /// Borrowed ASN.1/octet/bit value.
    pub value: PresentationValue<'a>,
}
/// Caller-storage presentation encoding failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PresentationSliceError {
    /// Original presentation validation failure.
    Invalid(PresentationError),
    /// Exact output capacity or encoded-size overflow.
    Output(SliceEncodeError),
}
impl fmt::Display for PresentationSliceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(error) => error.fmt(f),
            Self::Output(error) => error.fmt(f),
        }
    }
}
impl Error for PresentationSliceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Invalid(error) => Some(error),
            Self::Output(error) => Some(error),
        }
    }
}
impl From<PresentationError> for PresentationSliceError {
    fn from(error: PresentationError) -> Self {
        Self::Invalid(error)
    }
}
impl From<SliceEncodeError> for PresentationSliceError {
    fn from(error: SliceEncodeError) -> Self {
        Self::Output(error)
    }
}
pub(crate) fn sum(a: usize, b: usize) -> Result<usize, PresentationSliceError> {
    a.checked_add(b)
        .ok_or(SliceEncodeError::SizeOverflow.into())
}
pub(crate) struct Writer<'a> {
    output: Option<&'a mut [u8]>,
    offset: usize,
}
impl Writer<'_> {
    pub(crate) fn raw(&mut self, bytes: &[u8]) -> Result<(), PresentationSliceError> {
        let end = sum(self.offset, bytes.len())?;
        if let Some(output) = &mut self.output {
            output[self.offset..end].copy_from_slice(bytes);
        }
        self.offset = end;
        Ok(())
    }
    pub(crate) fn header(&mut self, tag: Tag, length: usize) -> Result<(), PresentationSliceError> {
        encoded_tlv_len(tag, length)?;
        let mut identifier = [0; 6];
        let count = encode_identifier_into(tag, &mut identifier)?;
        self.raw(&identifier[..count])?;
        let mut octets = [0; size_of::<usize>() + 1];
        let count = encode_length_into(length, &mut octets)?;
        self.raw(&octets[..count])
    }
    pub(crate) fn tlv(&mut self, tag: Tag, value: &[u8]) -> Result<(), PresentationSliceError> {
        self.header(tag, value.len())?;
        self.raw(value)
    }
    pub(crate) fn integer(&mut self, tag: Tag, value: i64) -> Result<(), PresentationSliceError> {
        let mut bytes = [0; 8];
        let length = encode_i64_into(value, &mut bytes)?;
        self.tlv(tag, &bytes[..length])
    }
    pub(crate) fn oid(
        &mut self,
        oid: ObjectIdentifierRef<'_>,
    ) -> Result<(), PresentationSliceError> {
        self.oid_tag(UNIVERSAL_OBJECT_IDENTIFIER, oid)
    }
    pub(crate) fn oid_tag(
        &mut self,
        tag: Tag,
        oid: ObjectIdentifierRef<'_>,
    ) -> Result<(), PresentationSliceError> {
        let length = oid.encoded_contents_len();
        self.header(tag, length)?;
        let end = sum(self.offset, length)?;
        if let Some(output) = &mut self.output {
            oid.encode_ber_contents_into(&mut output[self.offset..end])?;
        }
        self.offset = end;
        Ok(())
    }
}
pub(crate) fn measured(
    encode: impl FnOnce(&mut Writer<'_>) -> Result<(), PresentationSliceError>,
) -> Result<usize, PresentationSliceError> {
    let mut counter = Writer {
        output: None,
        offset: 0,
    };
    encode(&mut counter)?;
    Ok(counter.offset)
}
pub(crate) fn encode_into(
    output: &mut [u8],
    encode: impl Fn(&mut Writer<'_>) -> Result<(), PresentationSliceError>,
) -> Result<usize, PresentationSliceError> {
    let mut count = Writer {
        output: None,
        offset: 0,
    };
    encode(&mut count)?;
    let required = count.offset;
    if output.len() < required {
        return Err(SliceEncodeError::BufferTooSmall { required }.into());
    }
    let mut writer = Writer {
        output: Some(output),
        offset: 0,
    };
    encode(&mut writer)?;
    Ok(writer.offset)
}
#[cfg(feature = "alloc")]
pub(crate) fn append(
    output: &mut Vec<u8>,
    encode: impl Fn(&mut Writer<'_>) -> Result<(), PresentationSliceError>,
) -> Result<(), PresentationError> {
    let mut count = Writer {
        output: None,
        offset: 0,
    };
    let result = (|| {
        encode(&mut count)?;
        let required = sum(output.len(), count.offset)?;
        let start = output.len();
        output.resize(required, 0);
        encode(&mut Writer {
            output: Some(&mut output[start..]),
            offset: 0,
        })
    })();
    result.map_err(|error| match error {
        PresentationSliceError::Invalid(error) => error,
        PresentationSliceError::Output(error) => PresentationError::BerSlice(error),
    })
}
fn value_parts(value: PresentationValue<'_>) -> Result<(Tag, usize), PresentationSliceError> {
    match value {
        PresentationValue::SingleAsn1Type(bytes) => Ok((SINGLE_ASN1_TYPE, bytes.len())),
        PresentationValue::OctetAligned(bytes) => Ok((OCTET_ALIGNED, bytes.len())),
        PresentationValue::Arbitrary { unused_bits, bytes } => {
            openiec61850_ber::decode_bit_string_parts(unused_bits, bytes)
                .map_err(|_| PresentationError::InvalidBitString)?;
            Ok((ARBITRARY, sum(bytes.len(), 1)?))
        }
    }
}
fn pdv_length(value: BorrowedPresentationDataValue<'_>) -> Result<usize, PresentationSliceError> {
    if value.context_identifier <= 0 {
        return Err(PresentationError::InvalidContextIdentifier(value.context_identifier).into());
    }
    let mut length = encoded_tlv_len(UNIVERSAL_INTEGER, encoded_i64_len(value.context_identifier))?;
    if let Some(syntax) = value.transfer_syntax {
        length = sum(
            length,
            encoded_tlv_len(UNIVERSAL_OBJECT_IDENTIFIER, syntax.encoded_contents_len())?,
        )?;
    }
    let (tag, size) = value_parts(value.value)?;
    sum(length, encoded_tlv_len(tag, size)?)
}

pub(crate) fn single_data_length(
    context: i64,
    length: usize,
) -> Result<usize, PresentationSliceError> {
    if context <= 0 {
        return Err(PresentationError::InvalidContextIdentifier(context).into());
    }
    let identifier = encoded_tlv_len(UNIVERSAL_INTEGER, encoded_i64_len(context))?;
    let value = encoded_tlv_len(SINGLE_ASN1_TYPE, length)?;
    let sequence = encoded_tlv_len(UNIVERSAL_SEQUENCE, sum(identifier, value)?)?;
    Ok(encoded_tlv_len(FULLY_ENCODED_DATA, sequence)?)
}
fn encode_pdv(
    value: BorrowedPresentationDataValue<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    writer.header(UNIVERSAL_SEQUENCE, pdv_length(value)?)?;
    if let Some(oid) = value.transfer_syntax {
        writer.oid(oid)?;
    }
    writer.integer(UNIVERSAL_INTEGER, value.context_identifier)?;
    let (tag, length) = value_parts(value.value)?;
    writer.header(tag, length)?;
    match value.value {
        PresentationValue::SingleAsn1Type(bytes) | PresentationValue::OctetAligned(bytes) => {
            writer.raw(bytes)
        }
        PresentationValue::Arbitrary { unused_bits, bytes } => {
            writer.raw(&[unused_bits])?;
            writer.raw(bytes)
        }
    }
}
pub(crate) fn encode_values<'a>(
    values: impl Iterator<Item = BorrowedPresentationDataValue<'a>> + Clone,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    let mut length = 0;
    let mut count = 0;
    for value in values.clone() {
        length = sum(
            length,
            encoded_tlv_len(UNIVERSAL_SEQUENCE, pdv_length(value)?)?,
        )?;
        count += 1;
    }
    if count == 0 {
        return Err(PresentationError::EmptyPresentationDataValues.into());
    }
    writer.header(FULLY_ENCODED_DATA, length)?;
    for value in values {
        encode_pdv(value, writer)?;
    }
    Ok(())
}
pub(crate) fn encode_single(
    data: PresentationData<'_>,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    encode_values(
        core::iter::once(BorrowedPresentationDataValue {
            transfer_syntax: None,
            context_identifier: data.context_identifier,
            value: PresentationValue::SingleAsn1Type(data.single_asn1_type),
        }),
        writer,
    )
}
/// Encode all PDVs with capacity/validation preflight; preserve all bytes on error and trailing capacity on success.
/// # Errors
/// Empty list, invalid context/BIT STRING, encoded-size overflow or exact output capacity.
pub fn encode_fully_encoded_data_into(
    values: &[BorrowedPresentationDataValue<'_>],
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    encode_into(output, |writer| {
        encode_values(values.iter().copied(), writer)
    })
}
/// Encode single-ASN1-type presentation DATA directly into caller memory.
/// # Errors
/// Invalid context, encoded size or exact complete output capacity.
pub fn encode_presentation_data_into(
    data: PresentationData<'_>,
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    encode_into(output, |writer| encode_single(data, writer))
}
/// Encode simply encoded DATA in caller memory, preserving bytes on error/trailing capacity.
/// # Errors
/// Encoded size overflow or exact output capacity.
pub fn encode_simply_encoded_data_into(
    data: &[u8],
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    Ok(encode_tlv_into(SIMPLY_ENCODED_DATA, data, output)?)
}
pub(crate) fn encode_abort(
    abort: ProviderAbort,
    writer: &mut Writer<'_>,
) -> Result<(), PresentationSliceError> {
    if let Some(identifier) = abort
        .event_identifier
        .filter(|identifier| !(0..=32).contains(identifier))
    {
        return Err(PresentationError::InvalidEventIdentifier(identifier).into());
    }
    let length =
        usize::from(abort.reason.is_some()) * 3 + usize::from(abort.event_identifier.is_some()) * 3;
    writer.header(UNIVERSAL_SEQUENCE, length)?;
    if let Some(reason) = abort.reason {
        writer.integer(ABORT_REASON, reason as i64)?;
    }
    if let Some(identifier) = abort.event_identifier {
        writer.integer(EVENT_IDENTIFIER, identifier)?;
    }
    Ok(())
}
/// Encode ARP-PPDU with preflighted validation/capacity.
/// # Errors
/// Invalid event identifier, encoded size or complete output capacity.
pub fn encode_provider_abort_into(
    abort: ProviderAbort,
    output: &mut [u8],
) -> Result<usize, PresentationSliceError> {
    encode_into(output, |writer| encode_abort(abort, writer))
}

fn decode_pdv(input: &[u8]) -> Result<BorrowedPresentationDataValue<'_>, PresentationError> {
    let (first, fields) = decode_tlv(input)?;
    let (transfer_syntax, identifier, fields) = if first.tag == UNIVERSAL_OBJECT_IDENTIFIER {
        let syntax = ObjectIdentifierRef::from_ber_contents(first.value)?;
        let (identifier, fields) = decode_tlv(fields)?;
        (Some(syntax), identifier, fields)
    } else {
        (None, first, fields)
    };
    let identifier = decode_i64(expect_tag(identifier, UNIVERSAL_INTEGER)?.value)?;
    if identifier <= 0 {
        return Err(PresentationError::InvalidContextIdentifier(identifier));
    }
    let (value, fields) = decode_tlv(fields)?;
    if !fields.is_empty() {
        return Err(PresentationError::MissingField("end of PDV-list"));
    }
    let value = match value.tag {
        SINGLE_ASN1_TYPE => PresentationValue::SingleAsn1Type(value.value),
        OCTET_ALIGNED => PresentationValue::OctetAligned(value.value),
        ARBITRARY => {
            let bits = openiec61850_ber::decode_bit_string(value.value)
                .map_err(|_| PresentationError::InvalidBitString)?;
            PresentationValue::Arbitrary {
                unused_bits: bits.unused_bits,
                bytes: bits.bytes,
            }
        }
        _ => {
            return Err(PresentationError::UnexpectedTag {
                expected: SINGLE_ASN1_TYPE,
                actual: value.tag,
            });
        }
    };
    Ok(BorrowedPresentationDataValue {
        transfer_syntax,
        context_identifier: identifier,
        value,
    })
}
/// Fully validated, cloneable exact-size/fused PDV iterator borrowing input bytes/OIDs.
/// Constructor validates the entire list before exposing any entries.
#[derive(Clone)]
pub struct BorrowedPresentationValues<'a> {
    remaining: &'a [u8],
    count: usize,
}
impl fmt::Debug for BorrowedPresentationValues<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BorrowedPresentationValues")
            .field("remaining_octets", &self.remaining.len())
            .field("count", &self.count)
            .finish()
    }
}
impl<'a> BorrowedPresentationValues<'a> {
    /// Validate a complete fully-encoded user-data value under explicit limits, without allocation.
    /// # Errors
    /// BER/PDV validation, empty list, trailing input or PDU/PDV-count quota.
    /// ```
    /// use openiec61850_presentation::{PresentationData, DecodeLimits, BorrowedPresentationValues,
    ///     encode_presentation_data_into, PresentationValue};
    /// let mut output = [0; 64];
    /// let length = encode_presentation_data_into(PresentationData {
    ///     context_identifier: 3, single_asn1_type: &[0xa0, 0]
    /// }, &mut output).unwrap();
    /// let values = BorrowedPresentationValues::new(&output[..length], DecodeLimits::default()).unwrap();
    /// assert_eq!(values.len(), 1);
    /// assert_eq!(values.clone().next().unwrap().value, PresentationValue::SingleAsn1Type(&[0xa0, 0]));
    /// ```
    pub fn new(input: &'a [u8], limits: DecodeLimits) -> Result<Self, PresentationError> {
        enforce_pdu_limit(input, limits)?;
        let (data, remainder) = decode_tlv(input)?;
        let data = expect_tag(data, FULLY_ENCODED_DATA)?;
        if !remainder.is_empty() {
            return Err(PresentationError::MissingField(
                "single presentation user-data value",
            ));
        }
        let mut remaining = data.value;
        let mut count = 0;
        while !remaining.is_empty() {
            enforce_limit(count + 1, limits.max_pdvs, "PDV count")?;
            let (pdv, tail) = decode_tlv(remaining)?;
            decode_pdv(expect_tag(pdv, UNIVERSAL_SEQUENCE)?.value)?;
            count += 1;
            remaining = tail;
        }
        if count == 0 {
            return Err(PresentationError::EmptyPresentationDataValues);
        }
        Ok(Self {
            remaining: data.value,
            count,
        })
    }
}
impl<'a> Iterator for BorrowedPresentationValues<'a> {
    type Item = BorrowedPresentationDataValue<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.count == 0 {
            return None;
        }
        let (pdv, tail) = decode_tlv(self.remaining).ok()?;
        let value = decode_pdv(pdv.value).ok()?;
        self.remaining = tail;
        self.count -= 1;
        Some(value)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.count, Some(self.count))
    }
}
impl ExactSizeIterator for BorrowedPresentationValues<'_> {}
impl core::iter::FusedIterator for BorrowedPresentationValues<'_> {}
