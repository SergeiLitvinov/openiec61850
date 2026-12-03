//! Bounded SCL lexical decoding.
//! IEC 61850-6:2009 Table 45; XML Schema Part 2 base64Binary.
#[cfg(test)]
use alloc::vec;
use alloc::{borrow::Cow, string::String, vec::Vec};
use base64::{Engine as _, engine::general_purpose::STANDARD};

pub(crate) const XML_WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];

pub(crate) fn is_xml_whitespace(text: &str) -> bool {
    text.trim_matches(XML_WHITESPACE).is_empty()
}

pub(crate) fn decode_xml_attribute(value: &str) -> Result<Cow<'_, str>, &'static str> {
    // XML 1.0 section 3.3.3 normalizes literal whitespace before expanding references.
    let normalized = if value.contains(['\r', '\n', '\t']) {
        let mut text = String::with_capacity(value.len());
        let mut characters = value.chars().peekable();
        while let Some(character) = characters.next() {
            if character == '\r' && characters.peek() == Some(&'\n') {
                characters.next();
            }
            text.push(match character {
                '\r' | '\n' | '\t' => ' ',
                other => other,
            });
        }
        Cow::Owned(text)
    } else {
        Cow::Borrowed(value)
    };
    if normalized.contains('&') {
        return decode_xml_references(&normalized).map(Cow::Owned);
    }
    Ok(normalized)
}

pub(crate) fn decode_xml_text(value: &str, cdata: bool) -> Result<Cow<'_, str>, &'static str> {
    // XML 1.0 section 2.11 applies to literal input, before character references.
    let normalized = if value.contains('\r') {
        let mut text = String::with_capacity(value.len());
        let mut rest = value;
        while let Some((line, tail)) = rest.split_once('\r') {
            text.push_str(line);
            text.push('\n');
            rest = tail.strip_prefix('\n').unwrap_or(tail);
        }
        text.push_str(rest);
        Cow::Owned(text)
    } else {
        Cow::Borrowed(value)
    };
    if !cdata && normalized.contains('&') {
        return decode_xml_references(&normalized).map(Cow::Owned);
    }
    Ok(normalized)
}

pub(crate) fn is_xml_character(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..='\u{10ffff}')
}

pub(crate) fn decode_xml_references(value: &str) -> Result<String, &'static str> {
    let mut output = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        output.push_str(&rest[..at]);
        let end = rest[at..]
            .find(';')
            .map(|i| at + i)
            .ok_or("unterminated reference")?;
        let entity = &rest[at + 1..end];
        let ch = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "apos" => char::from(39),
            "quot" => char::from(34),
            _ => {
                let number = if let Some(hex) = entity.strip_prefix("#x") {
                    (!hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| u32::from_str_radix(hex, 16).ok())
                        .flatten()
                } else {
                    entity
                        .strip_prefix('#')
                        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|n| n.parse().ok())
                };
                number
                    .and_then(char::from_u32)
                    .filter(|c| is_xml_character(*c))
                    .ok_or("invalid character reference")?
            }
        };
        output.push(ch);
        rest = &rest[end + 1..];
    }
    output.push_str(rest);
    Ok(output)
}

/// Normalize scalar value text before validation or materialization.
/// Textual values retain their spaces. Binary values retain their original
/// text so the Base64 decoder can reject non-XML whitespace. Other values
/// accept only XML whitespace around the token.
pub fn normalize_value<'a>(basic_type: &str, lexical: &'a str) -> &'a str {
    if visible_string_max(basic_type).is_some() {
        return lexical;
    }
    match basic_type {
        "Octet64" | "EntryID" | "Unicode255" => lexical,
        _ => lexical.trim_matches(XML_WHITESPACE),
    }
}

/// Bit width of a fixed-width binary token in the supported SCL profile.
#[must_use]
pub fn bit_string_width(basic_type: &str) -> Option<u8> {
    match basic_type {
        "Dbpos" | "Tcmd" | "Check" => Some(2),
        "Quality" => Some(13),
        "TrgOps" => Some(6),
        "OptFlds" => Some(10),
        "SvOptFlds" => Some(5),
        _ => None,
    }
}

/// Resolve a fixed-width bit token or a type-specific two-bit enumeration label.
pub fn bit_string_digits<'a>(basic_type: &str, lexical: &'a str) -> Option<&'a str> {
    let width = bit_string_width(basic_type)?;
    let token = lexical.trim_matches(XML_WHITESPACE);
    let digits = match (basic_type, token) {
        ("Dbpos", "intermediate-state") | ("Tcmd", "stop") => "00",
        ("Dbpos", "off") | ("Tcmd", "lower") => "01",
        ("Dbpos", "on") | ("Tcmd", "higher") => "10",
        ("Dbpos", "bad-state") => "11",
        _ => token,
    };
    (digits.len() == usize::from(width) && digits.bytes().all(|bit| matches!(bit, b'0' | b'1')))
        .then_some(digits)
}

/// Fixed-width SCL bit field in MMS wire order, with zeroed trailing padding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SclBitString {
    bytes: [u8; 2],
    width: u8,
}

impl SclBitString {
    /// Pack the selected type's lexical token. An absent Val initializes all bits to zero.
    pub fn from_lexical(basic_type: &str, lexical: Option<&str>) -> Option<Self> {
        let width = bit_string_width(basic_type)?;
        let mut field = Self {
            bytes: [0; 2],
            width,
        };
        if let Some(text) = lexical {
            for (index, digit) in bit_string_digits(basic_type, text)?.bytes().enumerate() {
                if digit == b'1' {
                    field.bytes[index / 8] |= 0x80 >> (index % 8);
                }
            }
        }
        Some(field)
    }

    /// Import an MMS bit field only if its length, unused-bit count and padding
    /// match the selected SCL basic type.
    pub fn from_wire(basic_type: &str, bytes: &[u8], unused_bits: u8) -> Option<Self> {
        let mut field = Self::from_lexical(basic_type, None)?;
        if bytes.len() != field.bytes().len()
            || unused_bits != field.unused_bits()
            || bytes.last()? & ((1u8 << unused_bits) - 1) != 0
        {
            return None;
        }
        field.bytes[..bytes.len()].copy_from_slice(bytes);
        Some(field)
    }

    /// Packed significant bytes, most significant bit first.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.width).div_ceil(8)]
    }

    /// Number of unused low bits in the last byte.
    pub const fn unused_bits(&self) -> u8 {
        (8 - self.width % 8) % 8
    }

    /// Write the fixed-width binary Val token. A short buffer is left intact.
    pub fn write_digits<'a>(&self, output: &'a mut [u8]) -> Option<&'a str> {
        let result = output.get_mut(..usize::from(self.width))?;
        for (index, digit) in result.iter_mut().enumerate() {
            *digit = b'0' + ((self.bytes[index / 8] >> (7 - index % 8)) & 1);
        }
        core::str::from_utf8(result).ok()
    }
}

/// Explicit representation of the thirteen SCL Quality positions in a raw SV word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QualityWordFormat {
    /// Position zero is bit 31 of the network-order word.
    MostSignificantFirst,
    /// Position zero is numeric bit zero.
    PositionMask,
}

impl QualityWordFormat {
    /// Decode the declared representation. Any nonzero unassigned bit rejects the word.
    pub fn decode(self, word: u32) -> Option<SclBitString> {
        let aligned = match self {
            Self::MostSignificantFirst => word,
            Self::PositionMask => word.reverse_bits(),
        };
        if aligned.trailing_zeros() < 19 {
            return None;
        }
        Some(SclBitString {
            bytes: ((aligned >> 16) as u16).to_be_bytes(),
            width: 13,
        })
    }

    /// Encode an SCL Quality for a publisher. Other bit-field widths return None.
    pub fn encode(self, quality: SclBitString) -> Option<u32> {
        if quality.width != 13 {
            return None;
        }
        let aligned = u32::from(u16::from_be_bytes(quality.bytes)) << 16;
        Some(match self {
            Self::MostSignificantFirst => aligned,
            Self::PositionMask => aligned.reverse_bits(),
        })
    }
}

pub(crate) fn valid_visible_string(value: &str, max: u8) -> bool {
    value.len() <= usize::from(max) && value.bytes().all(|c| (0x20..=0x7e).contains(&c))
}

/// Maximum visible octets for the supported `VisString` basic types.
#[must_use]
pub fn visible_string_max(basic_type: &str) -> Option<u8> {
    match basic_type {
        "VisString32" => Some(32),
        "VisString64" => Some(64),
        "VisString65" => Some(65),
        "VisString129" => Some(129),
        "VisString255" => Some(255),
        _ => None,
    }
}

/// Parse an SCL unsignedInt attribute with XML whitespace and decimal sign handling.
///
/// # Errors
/// Invalid decimal spelling or a value outside the unsigned 32-bit range.
pub fn unsigned_int_attribute(token: &str) -> Result<u32, core::num::ParseIntError> {
    let token = token.trim_matches(XML_WHITESPACE);
    if token
        .strip_prefix('-')
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b == b'0'))
    {
        return Ok(0);
    }
    token.parse()
}

// Count providers are DA/BDA values. Their decimal spelling follows their
// unsigned basic type, independently of the XML unsignedInt attribute syntax.
pub(crate) fn count_provider_limit(basic_type: &str) -> Option<u32> {
    match basic_type {
        "INT8U" => Some(u8::MAX.into()),
        "INT16U" => Some(u16::MAX.into()),
        "INT24U" => Some(0xff_ffff),
        "INT32U" => Some(u32::MAX),
        _ => None,
    }
}

pub(crate) fn count_provider_value(text: &str, limit: u32) -> Option<u32> {
    text.trim_matches(XML_WHITESPACE)
        .parse()
        .ok()
        .filter(|value| *value <= limit)
}

pub(crate) fn xml_boolean(value: &str) -> Option<bool> {
    match value.trim_matches(XML_WHITESPACE) {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

pub(crate) fn enum_ordinal(token: &str) -> Option<i32> {
    token.trim_matches(XML_WHITESPACE).parse().ok()
}

/// Decode a finite FLOAT32 token at its declared width. Reject nonzero
/// significands that round to zero and preserve explicit signed zero.
pub fn decode_float32(token: &str) -> Option<f32> {
    let token = token.trim_matches(XML_WHITESPACE);
    let value = token.parse::<f32>().ok()?;
    (value.is_finite() && (value != 0.0 || zero_significand(token))).then_some(value)
}

/// Decode a finite FLOAT64 token with the same zero policy as FLOAT32.
pub fn decode_float64(token: &str) -> Option<f64> {
    let token = token.trim_matches(XML_WHITESPACE);
    let value = token.parse::<f64>().ok()?;
    (value.is_finite() && (value != 0.0 || zero_significand(token))).then_some(value)
}

fn zero_significand(token: &str) -> bool {
    let significand = token
        .split_once(['e', 'E'])
        .map_or(token, |(digits, _)| digits);
    !significand.bytes().any(|byte| matches!(byte, b'1'..=b'9'))
}

/// Decode an Octet64 value into at most 64 octets.
///
/// Accepts standard Base64 with canonical padding/unused bits and XML whitespace
/// (space, tab, CR, LF). Empty contents represent an empty octet string. Other
/// whitespace, URL-safe symbols, malformed encodings and more than 64 decoded
/// octets return None. Temporary storage is fixed at 88 encoded and 66 decoded
/// bytes; no allocation depends on untrusted lexical length.
///
/// # Examples
///
/// ```
/// use openiec61850_scl::lexical::decode_octet64;
///
/// assert_eq!(decode_octet64("AAH/gA=="), Some(vec![0, 1, 255, 128]));
/// assert_eq!(decode_octet64(""), Some(vec![]));
/// assert_eq!(decode_octet64("not base64!"), None);
/// ```
pub fn decode_octet64(lexical: &str) -> Option<Vec<u8>> {
    let mut decoded = [0; 66];
    let count = decode_octet64_scratch(lexical, &mut decoded)?;
    Some(decoded[..count].to_vec())
}

/// Decode an Octet64 assignment into caller storage without allocating.
/// Returns the number of bytes written, including zero for an empty value.
/// Invalid Base64, more than 64 decoded bytes or insufficient output space
/// returns None and leaves the entire output unchanged.
pub fn decode_octet64_into(lexical: &str, output: &mut [u8]) -> Option<usize> {
    let mut decoded = [0; 66];
    let count = decode_octet64_scratch(lexical, &mut decoded)?;
    output.get_mut(..count)?.copy_from_slice(&decoded[..count]);
    Some(count)
}

/// Write canonical padded Base64 into caller storage. A 64-byte Octet64 needs
/// 88 output bytes. Oversized input or insufficient capacity returns None
/// before writing. The returned text borrows the buffer.
pub fn encode_octet64_into<'a>(bytes: &[u8], output: &'a mut [u8]) -> Option<&'a str> {
    if bytes.len() > 64 {
        return None;
    }
    let encoded = output.get_mut(..bytes.len().div_ceil(3) * 4)?;
    STANDARD.encode_slice(bytes, &mut *encoded).ok()?;
    core::str::from_utf8(encoded).ok()
}

pub(crate) fn decode_octet64_scratch(lexical: &str, decoded: &mut [u8; 66]) -> Option<usize> {
    let count = decode_base64::<88>(lexical, decoded)?;
    (count <= 64).then_some(count)
}

/// Decode the supported `EntryID` lexical representation into exactly eight octets.
/// Uses the same canonical Base64 and XML whitespace rules as [`decode_octet64`].
pub fn decode_entry_id(lexical: &str) -> Option<[u8; 8]> {
    // Base64 reserves nine output bytes for twelve input bytes before checking padding.
    let mut decoded = [0; 9];
    let count = decode_base64::<12>(lexical, &mut decoded)?;
    decoded[..count].try_into().ok()
}

fn decode_base64<const ENCODED: usize>(lexical: &str, decoded: &mut [u8]) -> Option<usize> {
    let mut encoded = [0; ENCODED];
    let mut length = 0;
    for byte in lexical.bytes() {
        if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        *encoded.get_mut(length)? = byte;
        length += 1;
    }
    STANDARD.decode_slice(&encoded[..length], decoded).ok()
}

/// Decode an explicit RFC3339 UTC/offset timestamp into IEC seconds/fraction octets.
/// Dates outside the unsigned 32-bit IEC epoch are rejected rather than wrapped.
/// Leap seconds and the unknown offset `-00:00` are rejected.
/// Time quality defaults to zero; live clock quality remains an application responsibility.
pub fn decode_timestamp(lexical: &str) -> Option<[u8; 8]> {
    let lexical = lexical.trim_matches(XML_WHITESPACE);
    let instant = decode_explicit_instant(lexical)?;
    let seconds = u32::try_from(instant.unix_timestamp()).ok()?;
    let mut numerator = 0u128;
    let mut denominator = 1u128;
    if let Some(digits) = lexical.as_bytes()[19..].strip_prefix(b".") {
        // Each threshold k / 2^24 terminates within 24 decimal places.
        // The RFC3339 parser validates the input but retains only nanoseconds.
        for digit in digits
            .iter()
            .copied()
            .take(24)
            .take_while(u8::is_ascii_digit)
        {
            numerator = numerator * 10 + u128::from(digit - b'0');
            denominator *= 10;
        }
    }
    let fraction = u32::try_from((numerator << 24) / denominator).ok()?;
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&seconds.to_be_bytes());
    bytes[4..7].copy_from_slice(&fraction.to_be_bytes()[1..]);
    Some(bytes)
}
/// Decode a timestamp into the six-octet MMS binary-time epoch (1984-01-01 UTC).
/// Leap seconds and the unknown offset `-00:00` are rejected.
pub fn decode_entry_time(lexical: &str) -> Option<[u8; 6]> {
    let lexical = lexical.trim_matches(XML_WHITESPACE);
    let instant = decode_explicit_instant(lexical)?;
    let elapsed = instant
        .unix_timestamp_nanos()
        .checked_sub(441_763_200_000_000_000)?;
    if elapsed < 0 {
        return None;
    }
    let millis = u64::try_from(elapsed / 1_000_000).ok()?;
    let days = u16::try_from(millis / 86_400_000).ok()?;
    let mut bytes = [0; 6];
    bytes[..4].copy_from_slice(&((millis % 86_400_000) as u32).to_be_bytes());
    bytes[4..].copy_from_slice(&days.to_be_bytes());
    Some(bytes)
}

/// Write a losslessly reversible Timestamp Val into caller storage (at most 45 bytes).
/// A nonzero time-quality octet has no representation in this lexical profile.
/// An unrepresentable value or short output returns None without writing.
pub fn encode_timestamp_into(bytes: [u8; 8], output: &mut [u8]) -> Option<&str> {
    if bytes[7] != 0 {
        return None;
    }
    let seconds = u32::from_be_bytes(bytes[..4].try_into().ok()?);
    let ticks = u32::from_be_bytes([0, bytes[4], bytes[5], bytes[6]]);
    write_utc_instant(i64::from(seconds), ticks, 1 << 24, output)
}

/// Write a six-octet MMS binary time as a UTC EntryTime Val (at most 24 bytes).
/// Invalid milliseconds since midnight or short output returns None without writing.
pub fn encode_entry_time_into(bytes: [u8; 6], output: &mut [u8]) -> Option<&str> {
    let millis = u32::from_be_bytes(bytes[..4].try_into().ok()?);
    if millis >= 86_400_000 {
        return None;
    }
    let days = u16::from_be_bytes([bytes[4], bytes[5]]);
    let seconds = 441_763_200 + i64::from(days) * 86_400 + i64::from(millis / 1000);
    write_utc_instant(seconds, millis % 1000, 1000, output)
}

#[allow(
    clippy::cast_possible_truncation,
    reason = "Bounded field or fixture width"
)]
fn write_utc_instant(
    seconds: i64,
    mut remainder: u32,
    denominator: u32,
    output: &mut [u8],
) -> Option<&str> {
    let instant = time::OffsetDateTime::from_unix_timestamp(seconds).ok()?;
    let mut text = [0u8; 45];
    text[..19].copy_from_slice(b"0000-00-00T00:00:00");
    let year = u32::try_from(instant.year()).ok()?;
    for (offset, value) in [
        (0, year / 100),
        (2, year % 100),
        (5, u32::from(instant.month() as u8)),
        (8, u32::from(instant.day())),
        (11, u32::from(instant.hour())),
        (14, u32::from(instant.minute())),
        (17, u32::from(instant.second())),
    ] {
        text[offset] = b'0' + (value / 10) as u8;
        text[offset + 1] = b'0' + (value % 10) as u8;
    }
    let mut length = 19;
    if remainder != 0 {
        text[length] = b'.';
        length += 1;
        // Both denominators have terminating decimals (at most 24 digits).
        while remainder != 0 {
            remainder *= 10;
            text[length] = b'0' + (remainder / denominator) as u8;
            length += 1;
            remainder %= denominator;
        }
    }
    text[length] = b'Z';
    let result = output.get_mut(..=length)?;
    result.copy_from_slice(&text[..=length]);
    core::str::from_utf8(result).ok()
}

fn decode_explicit_instant(lexical: &str) -> Option<time::OffsetDateTime> {
    // RFC3339 places seconds at bytes 17..19. The parser otherwise maps :60
    // to the preceding second and treats an unknown offset as UTC.
    if lexical.as_bytes().get(17..19) == Some(b"60") || lexical.ends_with("-00:00") {
        return None;
    }
    time::OffsetDateTime::parse(lexical, &time::format_description::well_known::Rfc3339).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_fraction_uses_exact_wire_tick_boundaries() {
        for (fraction, tick) in [
            ("00000005960464477539062499999", 0u32),
            ("000000059604644775390625", 1),
            ("00000005960464477539062500001", 1),
            ("9999999999999999999999999", (1 << 24) - 1),
        ] {
            let lexical = alloc::format!("1970-01-01T01:00:00.{fraction}+01:00");
            let mut expected = [0; 8];
            expected[4..7].copy_from_slice(&tick.to_be_bytes()[1..]);
            assert_eq!(decode_timestamp(&lexical), Some(expected), "{lexical}");
        }
    }

    #[test]
    fn time_text_round_trips_wire_fraction_epoch_and_calendar_boundaries() {
        let mut text = [0xa5; 46];
        for lexical in [
            "1970-01-01T00:00:00Z",
            "2000-02-29T23:59:59.5Z",
            "2106-02-07T06:28:15.999999940395355224609375Z",
        ] {
            let wire = decode_timestamp(lexical).unwrap();
            assert_eq!(
                encode_timestamp_into(wire, &mut text[..lexical.len()]),
                Some(lexical)
            );
            assert_eq!(
                decode_timestamp(core::str::from_utf8(&text[..lexical.len()]).unwrap()),
                Some(wire)
            );
            text.fill(0xa5);
            assert_eq!(
                encode_timestamp_into(wire, &mut text[..lexical.len() - 1]),
                None
            );
            assert_eq!(text, [0xa5; 46]);
        }
        for shift in 0..24 {
            let mut wire = [0; 8];
            wire[4..7].copy_from_slice(&(1u32 << shift).to_be_bytes()[1..]);
            assert_eq!(
                decode_timestamp(encode_timestamp_into(wire, &mut text).unwrap()),
                Some(wire)
            );
        }
        for lexical in [
            "1984-01-01T00:00:00Z",
            "2000-02-29T12:00:00.12Z",
            "2163-06-06T23:59:59.999Z",
        ] {
            let wire = decode_entry_time(lexical).unwrap();
            assert_eq!(encode_entry_time_into(wire, &mut text), Some(lexical));
            text.fill(0xa5);
            assert_eq!(
                encode_entry_time_into(wire, &mut text[..lexical.len() - 1]),
                None
            );
            assert_eq!(text, [0xa5; 46]);
        }
        assert_eq!(
            encode_timestamp_into([0, 0, 0, 0, 0, 0, 0, 1], &mut text),
            None
        );
        assert_eq!(
            encode_entry_time_into([5, 38, 92, 0, 0, 0], &mut text),
            None
        );
        assert_eq!(text, [0xa5; 46]);
    }

    #[test]
    fn explicit_time_values_refuse_epoch_wrap() {
        assert_eq!(
            decode_timestamp("1970-01-01T01:00:00.5+01:00"),
            Some([0, 0, 0, 0, 0x80, 0, 0, 0])
        );
        assert_eq!(decode_timestamp("1969-12-31T23:59:59Z"), None);
        assert_eq!(
            decode_timestamp("2106-02-07T06:28:15Z"),
            Some([255, 255, 255, 255, 0, 0, 0, 0])
        );
        assert_eq!(decode_timestamp("2106-02-07T06:28:16Z"), None);

        assert_eq!(
            decode_entry_time("1984-01-01T01:00:00.0019+01:00"),
            Some([0, 0, 0, 1, 0, 0])
        );
        assert_eq!(decode_entry_time("1983-12-31T23:59:59.999999999Z"), None);
        assert_eq!(
            decode_entry_time("2163-06-06T23:59:59.999Z"),
            Some([5, 38, 91, 255, 255, 255])
        );
        assert_eq!(decode_entry_time("2163-06-07T00:00:00Z"), None);
    }

    #[test]
    fn entry_id_enforces_exact_width_and_canonical_base64() {
        assert_eq!(
            decode_entry_id("AAEC AwQF\r\nBgc="),
            Some([0, 1, 2, 3, 4, 5, 6, 7])
        );
        for invalid in [
            "",
            "AAECAwQFBg==",
            "AAECAwQFBgcI",
            "AAECAwQFBgd=",
            "\u{a0}AAECAwQFBgc=",
        ] {
            assert_eq!(decode_entry_id(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn raw_quality_formats_preserve_all_positions_and_reject_unassigned_bits() {
        use QualityWordFormat::{MostSignificantFirst, PositionMask};
        for positions in 0..8192u32 {
            let mut aligned = 0;
            for bit in 0..13 {
                if positions & (1 << bit) != 0 {
                    aligned |= 1 << (31 - bit);
                }
            }
            let quality = MostSignificantFirst.decode(aligned).unwrap();
            assert_eq!(quality.bytes(), &aligned.to_be_bytes()[..2]);
            assert_eq!(quality.unused_bits(), 3);
            assert_eq!(PositionMask.decode(positions), Some(quality));
            assert_eq!(PositionMask.encode(quality), Some(positions));
            assert_eq!(MostSignificantFirst.encode(quality), Some(aligned));
        }
        for bit in 0..19 {
            assert_eq!(MostSignificantFirst.decode(1 << bit), None);
            assert_eq!(PositionMask.decode(1 << (31 - bit)), None);
        }
        assert_eq!(
            PositionMask.encode(SclBitString::from_lexical("Check", None).unwrap()),
            None
        );
    }

    #[test]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Bounded field or fixture width"
    )]
    fn fixed_bit_fields_round_trip_all_values_and_reject_malformed_wire_shapes() {
        for (kind, width) in [
            ("Dbpos", 2),
            ("Tcmd", 2),
            ("Check", 2),
            ("Quality", 13),
            ("TrgOps", 6),
            ("OptFlds", 10),
            ("SvOptFlds", 5),
        ] {
            let unused = ((8 - width % 8) % 8) as u8;
            let mut output = [0xa5; 14];
            for value in 0u16..(1 << width) {
                let digits = alloc::format!("{value:0width$b}");
                let field = SclBitString::from_lexical(kind, Some(&digits)).unwrap();
                let packed = (value << unused).to_be_bytes();
                let bytes = &packed[2 - width.div_ceil(8)..];
                assert_eq!(field.bytes(), bytes);
                assert_eq!(field.unused_bits(), unused);
                assert_eq!(SclBitString::from_wire(kind, bytes, unused), Some(field));
                assert_eq!(field.write_digits(&mut output), Some(digits.as_str()));
            }
            let zero = SclBitString::from_lexical(kind, None).unwrap();
            output.fill(0xa5);
            assert_eq!(zero.write_digits(&mut output[..width - 1]), None);
            assert_eq!(output, [0xa5; 14]);
            assert_eq!(SclBitString::from_wire(kind, zero.bytes(), 255), None);
            assert_eq!(SclBitString::from_wire(kind, &[], unused), None);
            let bad = [0, 1];
            assert_eq!(
                SclBitString::from_wire(kind, &bad[2 - width.div_ceil(8)..], unused),
                None
            );
        }
    }

    #[test]
    fn fixed_bit_strings_trim_only_xml_whitespace_and_require_the_declared_width() {
        use crate::type_model::{LexicalValueStatus, TypeProfile, lexical_scalar_value_status};

        for (kind, width) in [
            ("Dbpos", 2),
            ("Quality", 13),
            ("OptFlds", 10),
            ("SvOptFlds", 5),
        ] {
            let token = "1".repeat(width);
            let check =
                |value: &str| lexical_scalar_value_status(TypeProfile::Supported, kind, value);
            assert_eq!(
                check(&alloc::format!(" \t{token}\r\n")),
                LexicalValueStatus::Valid
            );
            assert_eq!(
                check(&alloc::format!("\u{a0}{token}")),
                LexicalValueStatus::Invalid
            );
            assert_eq!(check(&token[..width - 1]), LexicalValueStatus::Invalid);
        }
    }
    #[test]
    fn octet64_decodes_binary_empty_and_xml_whitespace() {
        for (text, bytes) in [
            ("", &[][..]),
            (" \r\n\t ", &[][..]),
            ("AAH/gA==", &[0, 1, 255, 128][..]),
            (" A A H /\tg A =\r\n= ", &[0, 1, 255, 128][..]),
            ("AAEC", &[0, 1, 2][..]),
            ("Zg==", b"f".as_slice()),
            ("Zm8=", b"fo".as_slice()),
        ] {
            assert_eq!(decode_octet64(text).as_deref(), Some(bytes));
        }
    }
    #[test]
    fn octet64_enforces_decoded_boundary_without_length_based_allocation() {
        for count in [0, 1, 63, 64, 65, 66, 1000] {
            let bytes = vec![0xa5; count];
            let mut buffer = vec![0; count.div_ceil(3) * 4];
            let written = STANDARD.encode_slice(&bytes, &mut buffer).unwrap();
            let text = core::str::from_utf8(&buffer[..written]).unwrap();
            let mut output = [0x37; 65];
            let expected = (count <= 64).then_some(count);
            assert_eq!(decode_octet64_into(text, &mut output), expected);
            if let Some(length) = expected {
                assert_eq!(&output[..length], bytes);
                assert!(output[length..].iter().all(|&b| b == 0x37));
                if length > 0 {
                    output.fill(0x37);
                    assert_eq!(decode_octet64_into(text, &mut output[..length - 1]), None);
                    assert_eq!(output, [0x37; 65]);
                }
            } else {
                assert_eq!(output, [0x37; 65]);
            }
            assert_eq!(decode_octet64(text), expected.map(|_| bytes));
        }
        let mut output = [0x37; 3];
        assert_eq!(decode_octet64_into("AAECAB==", &mut output), None);
        assert_eq!(output, [0x37; 3]);
        assert_eq!(decode_octet64_into(" \t\n", &mut []), Some(0));
        assert!(decode_octet64(&"A".repeat(1_000_000)).is_none());
    }
    #[test]
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Bounded field or fixture width"
    )]
    fn octet64_caller_buffers_round_trip_every_length() {
        let bytes: [u8; 65] = core::array::from_fn(|index| index as u8);
        for length in 0usize..=64 {
            let size = length.div_ceil(3) * 4;
            let mut text = [0xff; 89];
            let mut decoded = [0; 64];
            if size > 0 {
                assert_eq!(
                    encode_octet64_into(&bytes[..length], &mut text[..size - 1]),
                    None
                );
                assert_eq!(text, [0xff; 89]);
            }
            let label = encode_octet64_into(&bytes[..length], &mut text[..size]).unwrap();
            assert_eq!(label.len(), size);
            assert_eq!(
                decode_octet64_into(label, &mut decoded[..length]),
                Some(length)
            );
            assert_eq!(&decoded[..length], &bytes[..length]);
            assert_eq!(text[size], 0xff);
        }
        let mut text = [0xff; 90];
        assert_eq!(encode_octet64_into(&bytes, &mut text), None);
        assert_eq!(text, [0xff; 90]);
    }

    #[test]
    fn octet64_rejects_noncanonical_padding_bits_alphabet_and_whitespace() {
        for text in [
            "A",
            "AA",
            "AA=",
            "AA===",
            "AAA",
            "A===",
            "=AAA",
            "AA==AA==",
            "AB==",
            "AAB=",
            "AA-_",
            "AAAA!",
            "AA==\0",
            "\u{a0}AA==",
            "AA==\u{b}",
            "AA==\u{2003}",
        ] {
            assert!(decode_octet64(text).is_none(), "{text:?}");
        }
    }
}
