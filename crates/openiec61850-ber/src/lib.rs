//! Strict ASN.1 Basic Encoding Rules primitives.
//!
//! Standard baseline: ITU-T X.690 (02/2021), including Erratum 1 (09/2021).
//! Verification: `OPEN-NORMATIVE`.
//!
//! The default decoder accepts definite-length TLVs and rejects non-minimal identifier and length
//! encodings. An explicit bounded entry point additionally validates nested constructed values and
//! supports constructed indefinite-length encoding.

#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(all(test, feature = "alloc"))]
use alloc::vec;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{error::Error, fmt};

mod oid;
pub use oid::{ObjectIdentifierArcs, ObjectIdentifierRef};

/// ASN.1 tag class encoded in the two most significant identifier bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Class {
    /// Types defined by ASN.1 itself.
    Universal = 0,
    /// Types whose meaning is defined by an application.
    Application = 1,
    /// Types whose meaning depends on their surrounding context.
    ContextSpecific = 2,
    /// Types defined for private use.
    Private = 3,
}

impl Class {
    const fn from_identifier(identifier: u8) -> Self {
        match identifier >> 6 {
            0 => Self::Universal,
            1 => Self::Application,
            2 => Self::ContextSpecific,
            3 => Self::Private,
            _ => unreachable!(),
        }
    }
}

/// A decoded ASN.1 identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tag {
    /// Tag class.
    pub class: Class,
    /// Whether the encoded value uses constructed form.
    pub constructed: bool,
    /// Tag number, including high-tag-number values.
    pub number: u32,
}

impl Tag {
    /// Creates a tag.
    pub const fn new(class: Class, constructed: bool, number: u32) -> Self {
        Self {
            class,
            constructed,
            number,
        }
    }
}

/// One borrowed BER TLV value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    /// Decoded identifier.
    pub tag: Tag,
    /// Contents octets, excluding identifier and length.
    pub value: &'a [u8],
    /// Total encoded size of this TLV.
    pub encoded_len: usize,
}

/// Borrowed BER BIT STRING contents with the padding octet removed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BitString<'a> {
    /// Number of unused least-significant bits in the final data octet (`0..=7`).
    pub unused_bits: u8,
    /// Bit-string data following the initial padding-count octet.
    pub bytes: &'a [u8],
}

/// Canonicality policy applied while decoding BER framing.
///
/// Both policies reject truncation and arithmetic overflow. `Permissive` additionally accepts
/// valid identifiers and definite lengths that use a non-minimal representation, which is useful
/// at an explicitly configured interoperability boundary. Indefinite-length support is selected
/// by the decoding entry point rather than this policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DecodePolicy {
    /// Require the shortest identifier and length representations.
    #[default]
    Strict,
    /// Accept non-minimal identifier and definite-length representations.
    Permissive,
}

/// Resource limits for recursive BER decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeLimits {
    /// Maximum number of constructed parent/child edges below the outer TLV.
    pub max_depth: usize,
    /// Maximum contents length of every definite or indefinite TLV.
    pub max_value_len: usize,
}

/// Zero-copy decoder over a borrowed stream containing consecutive BER values.
///
/// The decoder consumes only complete values. After the first malformed or truncated value it
/// yields the error once, retains the unread bytes, and becomes fused. A transport can append data
/// to its own receive buffer and create a new decoder over the retained plus newly received bytes.
#[derive(Clone, Debug)]
pub struct TlvStream<'a> {
    initial_len: usize,
    remaining: &'a [u8],
    policy: DecodePolicy,
    limits: DecodeLimits,
    failed: bool,
}

impl<'a> TlvStream<'a> {
    /// Creates a bounded decoder over `input`.
    pub const fn new(input: &'a [u8], policy: DecodePolicy, limits: DecodeLimits) -> Self {
        Self {
            initial_len: input.len(),
            remaining: input,
            policy,
            limits,
            failed: false,
        }
    }

    /// Returns bytes not consumed as complete TLVs.
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }

    /// Returns the number of bytes consumed as complete TLVs.
    pub const fn consumed_len(&self) -> usize {
        self.initial_len - self.remaining.len()
    }
}

impl<'a> Iterator for TlvStream<'a> {
    type Item = Result<Tlv<'a>, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining.is_empty() {
            return None;
        }
        match decode_tlv_with_limits(self.remaining, self.policy, self.limits) {
            Ok((tlv, remainder)) => {
                self.remaining = remainder;
                Some(Ok(tlv))
            }
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

impl core::iter::FusedIterator for TlvStream<'_> {}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_value_len: 16 * 1024 * 1024,
        }
    }
}

/// Error produced while decoding strict BER.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    /// More bytes are required to complete the current field.
    UnexpectedEof,
    /// A tag number cannot fit in the supported representation.
    TagNumberOverflow,
    /// A length cannot fit in the platform's address space.
    LengthOverflow,
    /// An identifier or length used a representation forbidden by strict mode.
    NonMinimalEncoding,
    /// Indefinite-length values were passed to a definite-only decoding entry point.
    IndefiniteLengthUnsupported,
    /// Primitive values cannot use indefinite-length encoding.
    IndefinitePrimitive,
    /// An end-of-contents marker appeared outside an indefinite constructed value.
    UnexpectedEndOfContents,
    /// A reserved end-of-contents identifier used a non-empty or constructed form.
    InvalidEndOfContents,
    /// Constructed values exceeded the configured recursion depth.
    NestingLimitExceeded,
    /// A value exceeded the configured contents-length limit.
    ValueLengthLimitExceeded,
    /// INTEGER contents are empty, non-minimal, or exceed `i64`.
    InvalidInteger,
    /// BOOLEAN contents contain other than exactly one octet.
    InvalidBoolean,
    /// BIT STRING contents have an invalid padding count or non-zero padding bits.
    InvalidBitString,
    /// NULL contents are not empty.
    InvalidNull,
    /// OBJECT IDENTIFIER contents are empty, malformed, or overflow an arc.
    InvalidObjectIdentifier,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnexpectedEof => "unexpected end of BER input",
            Self::TagNumberOverflow => "BER tag number exceeds u32",
            Self::LengthOverflow => "BER length exceeds the platform address space",
            Self::NonMinimalEncoding => "non-minimal BER encoding rejected by strict mode",
            Self::IndefiniteLengthUnsupported => {
                "indefinite BER length is not supported by this decoder"
            }
            Self::IndefinitePrimitive => "primitive BER value uses indefinite length",
            Self::UnexpectedEndOfContents => "unexpected BER end-of-contents marker",
            Self::InvalidEndOfContents => "invalid BER end-of-contents encoding",
            Self::NestingLimitExceeded => "BER constructed-value nesting limit exceeded",
            Self::ValueLengthLimitExceeded => "BER value length limit exceeded",
            Self::InvalidInteger => "invalid BER INTEGER contents",
            Self::InvalidBoolean => "invalid BER BOOLEAN contents",
            Self::InvalidBitString => "invalid BER BIT STRING contents",
            Self::InvalidNull => "invalid BER NULL contents",
            Self::InvalidObjectIdentifier => "invalid BER OBJECT IDENTIFIER contents",
        };
        formatter.write_str(message)
    }
}

impl Error for DecodeError {}

/// Error produced while constructing or encoding a BER value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// An OBJECT IDENTIFIER has fewer than two arcs or invalid first/second arcs.
    InvalidObjectIdentifier,
    /// Combining or encoding OBJECT IDENTIFIER arcs overflowed `u32`.
    ObjectIdentifierOverflow,
    /// BIT STRING padding count and data are inconsistent.
    InvalidBitString,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidObjectIdentifier => formatter.write_str("invalid OBJECT IDENTIFIER arcs"),
            Self::ObjectIdentifierOverflow => formatter.write_str("OBJECT IDENTIFIER arc overflow"),
            Self::InvalidBitString => formatter.write_str("invalid BER BIT STRING contents"),
        }
    }
}

impl Error for EncodeError {}

/// Owned ASN.1 OBJECT IDENTIFIER arcs.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ObjectIdentifier {
    arcs: Vec<u32>,
}

#[cfg(feature = "alloc")]
impl ObjectIdentifier {
    /// Constructs and validates an OBJECT IDENTIFIER.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError`] when fewer than two arcs are supplied, the first arc exceeds two,
    /// or a second arc paired with first arc zero/one exceeds 39.
    pub fn new(arcs: impl Into<Vec<u32>>) -> Result<Self, EncodeError> {
        let arcs = arcs.into();
        ObjectIdentifierRef::from_arcs(&arcs)?;
        Ok(Self { arcs })
    }

    /// Returns the numeric arcs.
    pub fn arcs(&self) -> &[u32] {
        &self.arcs
    }

    /// Borrow validated numeric arcs without allocation.
    pub fn as_borrowed(&self) -> ObjectIdentifierRef<'_> {
        ObjectIdentifierRef::validated_arcs(&self.arcs)
    }

    /// Decodes BER OBJECT IDENTIFIER contents, excluding tag and length.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError::InvalidObjectIdentifier`] for empty, non-minimal, truncated, or
    /// overflowing contents.
    pub fn from_ber_contents(contents: &[u8]) -> Result<Self, DecodeError> {
        let arcs = ObjectIdentifierRef::from_ber_contents(contents)?
            .arcs()
            .collect();
        Ok(Self { arcs })
    }

    /// Appends BER OBJECT IDENTIFIER contents, excluding tag and length.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError::ObjectIdentifierOverflow`] if the first two arcs cannot be combined.
    pub fn encode_ber_contents(&self, output: &mut Vec<u8>) -> Result<(), EncodeError> {
        let first = self.arcs[0]
            .checked_mul(40)
            .and_then(|value| value.checked_add(self.arcs[1]))
            .ok_or(EncodeError::ObjectIdentifierOverflow)?;
        encode_subidentifier(first, output);
        for arc in &self.arcs[2..] {
            encode_subidentifier(*arc, output);
        }
        Ok(())
    }
}

#[cfg(feature = "alloc")]
impl fmt::Display for ObjectIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, arc) in self.arcs.iter().enumerate() {
            if index != 0 {
                formatter.write_str(".")?;
            }
            write!(formatter, "{arc}")?;
        }
        Ok(())
    }
}

fn decode_subidentifier(contents: &[u8], position: &mut usize) -> Result<u32, DecodeError> {
    if *position >= contents.len() {
        return Err(DecodeError::InvalidObjectIdentifier);
    }
    let mut value = 0_u32;
    let mut first = true;
    loop {
        let octet = *contents
            .get(*position)
            .ok_or(DecodeError::InvalidObjectIdentifier)?;
        *position += 1;
        let payload = u32::from(octet & 0x7f);
        if first && payload == 0 && octet & 0x80 != 0 {
            return Err(DecodeError::InvalidObjectIdentifier);
        }
        first = false;
        value = value
            .checked_mul(128)
            .and_then(|current| current.checked_add(payload))
            .ok_or(DecodeError::InvalidObjectIdentifier)?;
        if octet & 0x80 == 0 {
            return Ok(value);
        }
    }
}

fn subidentifier_octets(mut value: u32) -> ([u8; 5], usize) {
    let mut bytes = [0; 5];
    let mut start = bytes.len();
    loop {
        start -= 1;
        bytes[start] = value.to_le_bytes()[0] & 0x7f;
        if start != bytes.len() - 1 {
            bytes[start] |= 0x80;
        }
        value >>= 7;
        if value == 0 {
            break;
        }
    }
    (bytes, start)
}
#[cfg(feature = "alloc")]
fn encode_subidentifier(value: u32, output: &mut Vec<u8>) {
    let (bytes, start) = subidentifier_octets(value);
    output.extend_from_slice(&bytes[start..]);
}

/// Decodes BER BOOLEAN contents.
///
/// BER represents false as zero and true as any non-zero octet. Encoders in this crate emit
/// `0xff` for true.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidBoolean`] unless `contents` contains exactly one octet.
pub fn decode_bool(contents: &[u8]) -> Result<bool, DecodeError> {
    match contents {
        [value] => Ok(*value != 0),
        _ => Err(DecodeError::InvalidBoolean),
    }
}

/// Appends BER BOOLEAN contents for `value`.
#[cfg(feature = "alloc")]
pub fn encode_bool(value: bool, output: &mut Vec<u8>) {
    output.push(if value { 0xff } else { 0 });
}

/// Decodes BER BIT STRING contents without copying the data octets.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidBitString`] for missing or out-of-range padding counts, padding
/// without data, or non-zero unused bits in the final octet.
pub fn decode_bit_string(contents: &[u8]) -> Result<BitString<'_>, DecodeError> {
    let (&unused_bits, bytes) = contents
        .split_first()
        .ok_or(DecodeError::InvalidBitString)?;
    let bit_string = BitString { unused_bits, bytes };
    if valid_bit_string(bit_string) {
        Ok(bit_string)
    } else {
        Err(DecodeError::InvalidBitString)
    }
}

/// Appends validated BER BIT STRING contents.
///
/// # Errors
///
/// Returns [`EncodeError::InvalidBitString`] when the padding count and data are inconsistent.
#[cfg(feature = "alloc")]
pub fn encode_bit_string(
    bit_string: BitString<'_>,
    output: &mut Vec<u8>,
) -> Result<(), EncodeError> {
    if !valid_bit_string(bit_string) {
        return Err(EncodeError::InvalidBitString);
    }
    output.push(bit_string.unused_bits);
    output.extend_from_slice(bit_string.bytes);
    Ok(())
}

/// Validate borrowed BIT STRING padding/data supplied separately, without allocation.
/// # Errors
/// Invalid unused-bits count, empty padding or nonzero low padding bits.
pub fn decode_bit_string_parts(
    unused_bits: u8,
    bytes: &[u8],
) -> Result<BitString<'_>, DecodeError> {
    let bits = BitString { unused_bits, bytes };
    if valid_bit_string(bits) {
        Ok(bits)
    } else {
        Err(DecodeError::InvalidBitString)
    }
}

fn valid_bit_string(bit_string: BitString<'_>) -> bool {
    let BitString { unused_bits, bytes } = bit_string;
    if unused_bits > 7 || (bytes.is_empty() && unused_bits != 0) {
        return false;
    }
    if let Some(last) = bytes.last() {
        let padding_mask = (1_u8 << unused_bits).wrapping_sub(1);
        if last & padding_mask != 0 {
            return false;
        }
    }
    true
}

/// Validates BER NULL contents.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidNull`] unless `contents` is empty.
pub fn decode_null(contents: &[u8]) -> Result<(), DecodeError> {
    if contents.is_empty() {
        Ok(())
    } else {
        Err(DecodeError::InvalidNull)
    }
}

/// Decodes minimal BER INTEGER contents into `i64`.
///
/// # Errors
///
/// Returns [`DecodeError::InvalidInteger`] for empty, non-minimal, or wider-than-64-bit contents.
pub fn decode_i64(contents: &[u8]) -> Result<i64, DecodeError> {
    if contents.is_empty() || contents.len() > size_of::<i64>() {
        return Err(DecodeError::InvalidInteger);
    }
    if contents.len() > 1
        && ((contents[0] == 0 && contents[1] & 0x80 == 0)
            || (contents[0] == 0xff && contents[1] & 0x80 != 0))
    {
        return Err(DecodeError::InvalidInteger);
    }
    let fill = if contents[0] & 0x80 == 0 { 0 } else { 0xff };
    let mut bytes = [fill; size_of::<i64>()];
    let offset = bytes.len() - contents.len();
    bytes[offset..].copy_from_slice(contents);
    Ok(i64::from_be_bytes(bytes))
}

fn integer_octets(value: i64) -> ([u8; 8], usize) {
    let bytes = value.to_be_bytes();
    let mut first = 0;
    while first < bytes.len() - 1
        && ((bytes[first] == 0 && bytes[first + 1] & 0x80 == 0)
            || (bytes[first] == 0xff && bytes[first + 1] & 0x80 != 0))
    {
        first += 1;
    }
    (bytes, first)
}
/// Exact minimal BER INTEGER contents length for an i64.
pub fn encoded_i64_len(value: i64) -> usize {
    8 - integer_octets(value).1
}
/// Writes minimal INTEGER contents into caller storage, preserving bytes on error.
/// # Errors
/// Exact output capacity failure.
pub fn encode_i64_into(value: i64, output: &mut [u8]) -> Result<usize, SliceEncodeError> {
    let (bytes, first) = integer_octets(value);
    let required = bytes.len() - first;
    require_capacity(output, required)?;
    output[..required].copy_from_slice(&bytes[first..]);
    Ok(required)
}
/// Appends minimal BER INTEGER contents for an i64 value.
#[cfg(feature = "alloc")]
pub fn encode_i64(value: i64, output: &mut Vec<u8>) {
    let (bytes, first) = integer_octets(value);
    output.extend_from_slice(&bytes[first..]);
}

/// Decodes one BER TLV and returns it together with the unconsumed input.
///
/// # Errors
///
/// Returns [`DecodeError`] for truncated, overflowing, non-minimal, or indefinite-length input.
pub fn decode_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), DecodeError> {
    decode_tlv_with_policy(input, DecodePolicy::Strict)
}

/// Decodes one BER TLV using an explicit canonicality policy.
///
/// # Errors
///
/// Returns [`DecodeError`] for truncated, overflowing, or indefinite-length input. Strict policy
/// additionally rejects non-minimal identifier and length representations.
pub fn decode_tlv_with_policy(
    input: &[u8],
    policy: DecodePolicy,
) -> Result<(Tlv<'_>, &[u8]), DecodeError> {
    let (tag, identifier_len) = decode_identifier_with_policy(input, policy)?;
    let after_identifier = &input[identifier_len..];
    let (value_len, length_len) = decode_length_with_policy(after_identifier, policy)?;
    let header_len = identifier_len
        .checked_add(length_len)
        .ok_or(DecodeError::LengthOverflow)?;
    let encoded_len = header_len
        .checked_add(value_len)
        .ok_or(DecodeError::LengthOverflow)?;

    if input.len() < encoded_len {
        return Err(DecodeError::UnexpectedEof);
    }

    Ok((
        Tlv {
            tag,
            value: &input[header_len..encoded_len],
            encoded_len,
        },
        &input[encoded_len..],
    ))
}

/// Decodes and structurally validates one BER value with explicit resource limits.
///
/// Definite constructed contents are recursively validated as a sequence of complete TLVs.
/// Constructed indefinite-length values are accepted and returned with their end-of-contents
/// marker excluded from [`Tlv::value`] but included in [`Tlv::encoded_len`].
///
/// # Errors
///
/// Returns [`DecodeError`] for malformed values, primitive indefinite lengths, stray or invalid
/// end-of-contents identifiers, or configured depth/length limit violations.
pub fn decode_tlv_with_limits(
    input: &[u8],
    policy: DecodePolicy,
    limits: DecodeLimits,
) -> Result<(Tlv<'_>, &[u8]), DecodeError> {
    let parsed = decode_bounded_value(input, policy, limits, 0)?;
    Ok((parsed, &input[parsed.encoded_len..]))
}

fn decode_bounded_value(
    input: &[u8],
    policy: DecodePolicy,
    limits: DecodeLimits,
    depth: usize,
) -> Result<Tlv<'_>, DecodeError> {
    if depth > limits.max_depth {
        return Err(DecodeError::NestingLimitExceeded);
    }
    let (tag, identifier_len) = decode_identifier_with_policy(input, policy)?;
    let (value_len, length_len) = decode_length_form(&input[identifier_len..], policy)?;
    let header_len = identifier_len
        .checked_add(length_len)
        .ok_or(DecodeError::LengthOverflow)?;

    if tag.class == Class::Universal && tag.number == 0 {
        return match (tag.constructed, value_len) {
            (false, Some(0)) => Err(DecodeError::UnexpectedEndOfContents),
            _ => Err(DecodeError::InvalidEndOfContents),
        };
    }

    match value_len {
        Some(value_len) => {
            decode_bounded_definite(input, tag, header_len, value_len, policy, limits, depth)
        }
        None => decode_bounded_indefinite(input, tag, header_len, policy, limits, depth),
    }
}

fn decode_bounded_definite(
    input: &[u8],
    tag: Tag,
    header_len: usize,
    value_len: usize,
    policy: DecodePolicy,
    limits: DecodeLimits,
    depth: usize,
) -> Result<Tlv<'_>, DecodeError> {
    if value_len > limits.max_value_len {
        return Err(DecodeError::ValueLengthLimitExceeded);
    }
    let encoded_len = header_len
        .checked_add(value_len)
        .ok_or(DecodeError::LengthOverflow)?;
    if input.len() < encoded_len {
        return Err(DecodeError::UnexpectedEof);
    }
    let value = &input[header_len..encoded_len];
    if tag.constructed {
        let mut children = value;
        while !children.is_empty() {
            let child = decode_bounded_value(children, policy, limits, depth + 1)?;
            children = &children[child.encoded_len..];
        }
    }
    Ok(Tlv {
        tag,
        value,
        encoded_len,
    })
}

fn decode_bounded_indefinite(
    input: &[u8],
    tag: Tag,
    header_len: usize,
    policy: DecodePolicy,
    limits: DecodeLimits,
    depth: usize,
) -> Result<Tlv<'_>, DecodeError> {
    if !tag.constructed {
        return Err(DecodeError::IndefinitePrimitive);
    }
    let mut offset = header_len;
    loop {
        let remaining = input.get(offset..).ok_or(DecodeError::UnexpectedEof)?;
        if remaining.starts_with(&[0, 0]) {
            let value_len = offset - header_len;
            if value_len > limits.max_value_len {
                return Err(DecodeError::ValueLengthLimitExceeded);
            }
            let encoded_len = offset.checked_add(2).ok_or(DecodeError::LengthOverflow)?;
            return Ok(Tlv {
                tag,
                value: &input[header_len..offset],
                encoded_len,
            });
        }
        if remaining.is_empty() {
            return Err(DecodeError::UnexpectedEof);
        }
        let child = decode_bounded_value(remaining, policy, limits, depth + 1)?;
        offset = offset
            .checked_add(child.encoded_len)
            .ok_or(DecodeError::LengthOverflow)?;
        if offset - header_len > limits.max_value_len {
            return Err(DecodeError::ValueLengthLimitExceeded);
        }
    }
}

/// Decodes a BER identifier and returns the tag and bytes consumed.
///
/// # Errors
///
/// Returns [`DecodeError`] if the identifier is truncated, non-minimal, or exceeds `u32`.
pub fn decode_identifier(input: &[u8]) -> Result<(Tag, usize), DecodeError> {
    decode_identifier_with_policy(input, DecodePolicy::Strict)
}

/// Decodes a BER identifier using an explicit canonicality policy.
///
/// # Errors
///
/// Returns [`DecodeError`] if the identifier is truncated or exceeds `u32`. Strict policy also
/// rejects a high-tag-number representation with leading zero groups or a value below 31.
pub fn decode_identifier_with_policy(
    input: &[u8],
    policy: DecodePolicy,
) -> Result<(Tag, usize), DecodeError> {
    let first = *input.first().ok_or(DecodeError::UnexpectedEof)?;
    let class = Class::from_identifier(first);
    let constructed = first & 0x20 != 0;
    let low_number = first & 0x1f;

    if low_number != 0x1f {
        return Ok((Tag::new(class, constructed, u32::from(low_number)), 1));
    }

    let mut number = 0_u32;
    for (offset, octet) in input[1..].iter().copied().enumerate() {
        let payload = u32::from(octet & 0x7f);
        if policy == DecodePolicy::Strict && offset == 0 && payload == 0 {
            return Err(DecodeError::NonMinimalEncoding);
        }
        number = number
            .checked_mul(128)
            .and_then(|value| value.checked_add(payload))
            .ok_or(DecodeError::TagNumberOverflow)?;

        if octet & 0x80 == 0 {
            if policy == DecodePolicy::Strict && number < 31 {
                return Err(DecodeError::NonMinimalEncoding);
            }
            return Ok((Tag::new(class, constructed, number), offset + 2));
        }
    }

    Err(DecodeError::UnexpectedEof)
}

/// Decodes a definite BER length and returns its value and bytes consumed.
///
/// # Errors
///
/// Returns [`DecodeError`] for truncated, overflowing, non-minimal, or indefinite lengths.
pub fn decode_length(input: &[u8]) -> Result<(usize, usize), DecodeError> {
    decode_length_with_policy(input, DecodePolicy::Strict)
}

/// Decodes a definite BER length using an explicit canonicality policy.
///
/// # Errors
///
/// Returns [`DecodeError`] for truncated, overflowing, or indefinite lengths. Strict policy also
/// rejects leading zero length octets and long-form encodings of values below 128.
pub fn decode_length_with_policy(
    input: &[u8],
    policy: DecodePolicy,
) -> Result<(usize, usize), DecodeError> {
    match decode_length_form(input, policy)? {
        (Some(length), consumed) => Ok((length, consumed)),
        (None, _) => Err(DecodeError::IndefiniteLengthUnsupported),
    }
}

fn decode_length_form(
    input: &[u8],
    policy: DecodePolicy,
) -> Result<(Option<usize>, usize), DecodeError> {
    let first = *input.first().ok_or(DecodeError::UnexpectedEof)?;
    if first & 0x80 == 0 {
        return Ok((Some(usize::from(first)), 1));
    }
    if first == 0x80 {
        return Ok((None, 1));
    }

    let octet_count = usize::from(first & 0x7f);
    if octet_count > size_of::<usize>() {
        return Err(DecodeError::LengthOverflow);
    }
    if input.len() <= octet_count {
        return Err(DecodeError::UnexpectedEof);
    }
    if policy == DecodePolicy::Strict && input[1] == 0 {
        return Err(DecodeError::NonMinimalEncoding);
    }

    let mut length = 0_usize;
    for octet in &input[1..=octet_count] {
        length = length
            .checked_mul(256)
            .and_then(|value| value.checked_add(usize::from(*octet)))
            .ok_or(DecodeError::LengthOverflow)?;
    }
    if policy == DecodePolicy::Strict && length < 128 {
        return Err(DecodeError::NonMinimalEncoding);
    }

    Ok((Some(length), octet_count + 1))
}

/// Failure encoding into caller-owned storage. Failure leaves the buffer untouched.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SliceEncodeError {
    /// Required total length, allowing an exact capacity retry.
    BufferTooSmall {
        /// Required number of output bytes.
        required: usize,
    },
    /// The complete encoded length exceeds the platform's addressable size.
    SizeOverflow,
}
impl fmt::Display for SliceEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { required } => {
                write!(formatter, "BER output requires {required} bytes")
            }
            Self::SizeOverflow => formatter.write_str("BER encoded size overflow"),
        }
    }
}
impl Error for SliceEncodeError {}

fn identifier_octets(tag: Tag) -> ([u8; 6], usize) {
    let mut bytes = [0; 6];
    let prefix = ((tag.class as u8) << 6) | (u8::from(tag.constructed) << 5);
    if tag.number < 31 {
        bytes[0] = prefix | tag.number.to_le_bytes()[0];
        return (bytes, 1);
    }
    bytes[0] = prefix | 0x1f;
    let mut number = tag.number;
    let mut reversed = [0_u8; 5];
    let mut used = 0;
    loop {
        reversed[used] = number.to_le_bytes()[0] & 0x7f;
        used += 1;
        number >>= 7;
        if number == 0 {
            break;
        }
    }
    for (out, index) in (0..used).rev().enumerate() {
        bytes[out + 1] = reversed[index] | (u8::from(index != 0) << 7);
    }
    (bytes, used + 1)
}
fn length_octets(length: usize) -> ([u8; 1 + core::mem::size_of::<usize>()], usize) {
    let mut output = [0; 1 + core::mem::size_of::<usize>()];
    if length < 128 {
        output[0] = length.to_le_bytes()[0];
        return (output, 1);
    }
    let bytes = length.to_be_bytes();
    let start = bytes
        .iter()
        .position(|octet| *octet != 0)
        .unwrap_or(bytes.len() - 1);
    let count = bytes.len() - start;
    output[0] = 0x80 | count.to_le_bytes()[0];
    output[1..=count].copy_from_slice(&bytes[start..]);
    (output, count + 1)
}
fn require_capacity(output: &[u8], required: usize) -> Result<(), SliceEncodeError> {
    if output.len() < required {
        Err(SliceEncodeError::BufferTooSmall { required })
    } else {
        Ok(())
    }
}
/// Encode a minimal identifier without allocation. Return bytes written; preserve trailing bytes.
/// # Errors
/// Insufficient capacity, leaving all output untouched.
pub fn encode_identifier_into(tag: Tag, output: &mut [u8]) -> Result<usize, SliceEncodeError> {
    let (bytes, size) = identifier_octets(tag);
    require_capacity(output, size)?;
    output[..size].copy_from_slice(&bytes[..size]);
    Ok(size)
}
/// Encode a minimal definite length without allocation. Preserve trailing bytes.
/// # Errors
/// Insufficient capacity, leaving all output untouched.
pub fn encode_length_into(length: usize, output: &mut [u8]) -> Result<usize, SliceEncodeError> {
    let (bytes, size) = length_octets(length);
    require_capacity(output, size)?;
    output[..size].copy_from_slice(&bytes[..size]);
    Ok(size)
}
/// Exact complete definite-length TLV size, without allocating or accessing a value buffer.
/// # Errors
/// Encoded length cannot fit in usize.
pub fn encoded_tlv_len(tag: Tag, value_length: usize) -> Result<usize, SliceEncodeError> {
    let (_, identifier) = identifier_octets(tag);
    let (_, length) = length_octets(value_length);
    value_length
        .checked_add(identifier)
        .and_then(|total| total.checked_add(length))
        .ok_or(SliceEncodeError::SizeOverflow)
}
/// Encode a complete definite-length TLV into caller storage without allocation.
/// Return the total bytes written; preserve trailing bytes. Check capacity before writing
/// anything, so retry after failure never publishes a partial header or value.
/// # Errors
/// Capacity or addressable-size overflow, leaving all output untouched.
pub fn encode_tlv_into(
    tag: Tag,
    value: &[u8],
    output: &mut [u8],
) -> Result<usize, SliceEncodeError> {
    let required = encoded_tlv_len(tag, value.len())?;
    require_capacity(output, required)?;
    let (identifier, identifier_size) = identifier_octets(tag);
    let (length, length_size) = length_octets(value.len());
    output[..identifier_size].copy_from_slice(&identifier[..identifier_size]);
    let header_size = identifier_size + length_size;
    output[identifier_size..header_size].copy_from_slice(&length[..length_size]);
    output[header_size..required].copy_from_slice(value);
    Ok(required)
}
/// Appends a BER identifier to `output`.
#[cfg(feature = "alloc")]
pub fn encode_identifier(tag: Tag, output: &mut Vec<u8>) {
    let (bytes, size) = identifier_octets(tag);
    output.extend_from_slice(&bytes[..size]);
}
/// Appends a minimal definite BER length to `output`.
#[cfg(feature = "alloc")]
pub fn encode_length(length: usize, output: &mut Vec<u8>) {
    let (bytes, size) = length_octets(length);
    output.extend_from_slice(&bytes[..size]);
}
/// Appends a complete definite-length BER TLV to `output`.
#[cfg(feature = "alloc")]
pub fn encode_tlv(tag: Tag, value: &[u8], output: &mut Vec<u8>) {
    encode_identifier(tag, output);
    encode_length(value.len(), output);
    output.extend_from_slice(value);
}

#[cfg(test)]
mod core_tests {
    use super::*;
    #[test]
    fn caller_buffer_exact_vectors_and_capacity_retry_are_atomic() {
        let tag = Tag::new(Class::ContextSpecific, true, 16384);
        let value = [0x5a; 128];
        let mut output = [0xa5; 136];
        assert_eq!(encoded_tlv_len(tag, value.len()), Ok(134));
        assert_eq!(
            encode_tlv_into(tag, &value, &mut output[..133]),
            Err(SliceEncodeError::BufferTooSmall { required: 134 })
        );
        assert_eq!(output, [0xa5; 136]);
        assert_eq!(encode_tlv_into(tag, &value, &mut output), Ok(134));
        assert_eq!(&output[..6], &[0xbf, 0x81, 0x80, 0x00, 0x81, 0x80]);
        assert_eq!(&output[6..134], &value);
        assert_eq!(&output[134..], &[0xa5; 2]);
        let (tlv, rest) = decode_tlv(&output[..134]).unwrap();
        assert_eq!(tlv.tag, tag);
        assert_eq!(tlv.value, value);
        assert_eq!(rest, []);
    }
    #[test]
    fn caller_buffer_extreme_identifier_length_and_overflow() {
        for number in [0, 30, 31, 127, 128, 16383, 16384, u32::MAX] {
            for class in [
                Class::Universal,
                Class::Application,
                Class::ContextSpecific,
                Class::Private,
            ] {
                for constructed in [false, true] {
                    let tag = Tag::new(class, constructed, number);
                    let mut bytes = [0xa5; 8];
                    let size = encode_tlv_into(tag, &[], &mut bytes).unwrap();
                    assert_eq!(decode_tlv(&bytes[..size]).unwrap().0.tag, tag);
                    assert_eq!(bytes[size], 0xa5);
                }
            }
        }
        let mut output = [0xa5; 16];
        let tag = Tag::new(Class::Universal, false, 4);
        assert_eq!(
            encoded_tlv_len(tag, usize::MAX),
            Err(SliceEncodeError::SizeOverflow)
        );
        let size = encode_length_into(usize::MAX, &mut output).unwrap();
        assert_eq!(size, 1 + core::mem::size_of::<usize>());
        assert_eq!(&output[1..size], &usize::MAX.to_be_bytes());
        let mut tiny = [0xa5];
        assert_eq!(
            encode_length_into(128, &mut tiny),
            Err(SliceEncodeError::BufferTooSmall { required: 2 })
        );
        assert_eq!(tiny, [0xa5]);
        assert_eq!(
            encode_identifier_into(Tag::new(Class::Private, true, u32::MAX), &mut tiny),
            Err(SliceEncodeError::BufferTooSmall { required: 6 })
        );
        assert_eq!(tiny, [0xa5]);
    }
    #[test]
    fn core_only_stream_and_bounded_indefinite_decoding() {
        let bytes = [0x30, 0x80, 0x01, 0x01, 0xff, 0x00, 0x00];
        let limits = DecodeLimits {
            max_depth: 1,
            max_value_len: 16,
        };
        let (tlv, tail) = decode_tlv_with_limits(&bytes, DecodePolicy::Strict, limits).unwrap();
        assert_eq!(tail, []);
        assert_eq!(tlv.value, [0x01, 0x01, 0xff]);
        assert_eq!(
            decode_bool(decode_tlv(tlv.value).unwrap().0.value),
            Ok(true)
        );
        let input = [0x01, 0x01, 0xff, 0x04, 0x02, 0x00];
        let mut stream = TlvStream::new(&input, DecodePolicy::Strict, limits);
        assert_eq!(stream.next().unwrap().unwrap().value, [0xff]);
        assert_eq!(stream.consumed_len(), 3);
        assert_eq!(stream.next(), Some(Err(DecodeError::UnexpectedEof)));
        assert_eq!(stream.remaining(), &input[3..]);
        assert_eq!(stream.next(), None);
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests;
