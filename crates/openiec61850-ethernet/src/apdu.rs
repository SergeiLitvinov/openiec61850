//! Borrowed bounded GOOSE and Sampled Values APDU codecs.
//!
//! Standard baseline: IEC 61850-8-1:2011+A1:2020 CSV and IEC
//! 61850-9-2:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

pub mod management;

use core::error::Error;
use core::fmt;

use openiec61850_ber::{
    Class, DecodeError, DecodeLimits, DecodePolicy, Tag, Tlv, decode_bool, decode_tlv_with_limits,
};

use crate::goose::{GooseMessage, GooseTransmission};
use crate::sampled_values::{
    SampleSynchronization, SampledValuesMessage, SampledValuesPublication,
};

const GOOSE_OUTER: Tag = Tag::new(Class::Application, true, 1);
const SV_OUTER: Tag = Tag::new(Class::Application, true, 0);
const SEQUENCE: Tag = Tag::new(Class::Universal, true, 16);

/// APDU string, collection, and total-size limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ApduLimits {
    /// Maximum complete APDU contents bytes.
    pub max_apdu_octets: usize,
    /// Maximum identifier/reference string bytes.
    pub max_string_octets: usize,
    /// Maximum GOOSE data-set entries or SV ASDUs.
    pub max_entries: usize,
    /// Maximum raw GOOSE allData or SV sample bytes.
    pub max_data_octets: usize,
}

impl Default for ApduLimits {
    fn default() -> Self {
        Self {
            max_apdu_octets: 1492,
            max_string_octets: 256,
            max_entries: 256,
            max_data_octets: 1400,
        }
    }
}

/// GOOSE/SV APDU decode or encode failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApduError {
    /// BER framing failed strict bounded validation.
    Ber(DecodeError),
    /// Outer or field tag differs from the required schema position.
    UnexpectedTag,
    /// Required field is absent or trailing fields remain.
    FieldOrder,
    /// Unsigned integer is empty, negative, non-minimal, or wider than `u32`.
    InvalidUnsigned,
    /// VisibleString is non-ASCII or exceeds its bound.
    InvalidString,
    /// UTC time is not exactly eight octets.
    InvalidUtcTime,
    /// SV grandmaster identity is not exactly eight octets.
    InvalidGmIdentity,
    /// GOOSE allData count differs from `numDatSetEntries`.
    EntryCount,
    /// SV `noASDU` differs from the decoded ASDU count.
    AsduCount,
    /// SV synchronization value is reserved or exceeds one octet.
    Synchronization,
    /// APDU, collection, string, or data resource bound was exceeded.
    ResourceLimit(usize),
    /// Output buffer cannot contain the encoded APDU.
    OutputTooSmall(usize),
    /// Encoded BER length cannot be represented.
    LengthOverflow,
}

impl fmt::Display for ApduError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ber(error) => error.fmt(formatter),
            Self::UnexpectedTag => formatter.write_str("unexpected IEC 61850 APDU tag"),
            Self::FieldOrder => formatter.write_str("invalid IEC 61850 APDU field order"),
            Self::InvalidUnsigned => formatter.write_str("invalid unsigned APDU integer"),
            Self::InvalidString => formatter.write_str("invalid APDU VisibleString"),
            Self::InvalidUtcTime => formatter.write_str("invalid APDU UTC time"),
            Self::InvalidGmIdentity => {
                formatter.write_str("invalid SV grandmaster identity length")
            }
            Self::EntryCount => formatter.write_str("GOOSE data-set entry count mismatch"),
            Self::AsduCount => formatter.write_str("SV ASDU count mismatch"),
            Self::Synchronization => formatter.write_str("invalid SV synchronization value"),
            Self::ResourceLimit(limit) => write!(formatter, "APDU exceeds limit {limit}"),
            Self::OutputTooSmall(required) => {
                write!(formatter, "APDU output needs {required} octets")
            }
            Self::LengthOverflow => formatter.write_str("APDU BER length overflow"),
        }
    }
}

impl Error for ApduError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ber(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DecodeError> for ApduError {
    fn from(error: DecodeError) -> Self {
        Self::Ber(error)
    }
}

impl fmt::Debug for GoosePdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoosePdu")
            .field("time_allowed_to_live_ms", &self.time_allowed_to_live_ms)
            .field("state_number", &self.state_number)
            .field("sequence_number", &self.sequence_number)
            .field("simulation", &self.simulation)
            .field("configuration_revision", &self.configuration_revision)
            .field("needs_commissioning", &self.needs_commissioning)
            .field("data_entry_count", &self.data_entry_count)
            .field("data_len", &self.all_data.len())
            .field("security_present", &self.security.is_some())
            .finish_non_exhaustive()
    }
}

/// Borrowed GOOSE PDU.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct GoosePdu<'a> {
    /// GOOSE control-block reference.
    pub control_block_reference: &'a str,
    /// `timeAllowedToLive` in milliseconds.
    pub time_allowed_to_live_ms: u32,
    /// Data-set reference.
    pub data_set: &'a str,
    /// Optional GOOSE identifier.
    pub goose_id: Option<&'a str>,
    /// Eight-octet IEC UTC time.
    pub timestamp: &'a [u8; 8],
    /// `stNum`.
    pub state_number: u32,
    /// `sqNum`.
    pub sequence_number: u32,
    /// Simulation flag.
    pub simulation: bool,
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Needs-commissioning flag.
    pub needs_commissioning: bool,
    /// Number of BER Data values in `all_data`.
    pub data_entry_count: u32,
    /// Encoded consecutive MMS Data TLVs inside `allData`.
    pub all_data: &'a [u8],
    /// Optional preserved security octets.
    pub security: Option<&'a [u8]>,
}

impl GoosePdu<'_> {
    /// State-change time in nanoseconds since the Unix epoch, rounded down.
    /// The original UTC quality octet is available in `timestamp[7]`.
    #[must_use]
    pub fn timestamp_ns(&self) -> u64 {
        utc_time_ns(*self.timestamp)
    }

    /// Converts wire metadata to subscriber state-machine input.
    #[must_use]
    pub const fn message(&self) -> GooseMessage {
        GooseMessage {
            state_number: self.state_number,
            sequence_number: self.sequence_number,
            configuration_revision: self.configuration_revision,
            time_allowed_to_live_ms: self.time_allowed_to_live_ms,
            simulation: self.simulation,
            needs_commissioning: self.needs_commissioning,
        }
    }
}

/// Builds an encodable GOOSE PDU view from publisher metadata and borrowed application data.
#[must_use]
pub const fn goose_pdu_from_transmission<'a>(
    control_block_reference: &'a str,
    data_set: &'a str,
    goose_id: Option<&'a str>,
    timestamp: &'a [u8; 8],
    transmission: GooseTransmission,
    data_entry_count: u32,
    all_data: &'a [u8],
) -> GoosePdu<'a> {
    GoosePdu {
        control_block_reference,
        time_allowed_to_live_ms: transmission.time_allowed_to_live_ms,
        data_set,
        goose_id,
        timestamp,
        state_number: transmission.state_number,
        sequence_number: transmission.sequence_number,
        simulation: transmission.simulation,
        configuration_revision: transmission.configuration_revision,
        needs_commissioning: transmission.needs_commissioning,
        data_entry_count,
        all_data,
        security: None,
    }
}

/// Decodes one complete strict GOOSE APDU without allocation.
///
/// # Errors
///
/// Returns [`ApduError`] for BER, schema-order, value, count, or resource violations.
pub fn decode_goose_apdu(input: &[u8], limits: ApduLimits) -> Result<GoosePdu<'_>, ApduError> {
    validate_limits(input, limits)?;
    let outer = complete_outer(input, GOOSE_OUTER, limits)?;
    let mut fields = Fields::new(outer.value, limits);
    let control_block_reference = visible(fields.required(context(false, 0))?, limits)?;
    let time_allowed_to_live_ms = unsigned(fields.required(context(false, 1))?)?;
    let data_set = visible(fields.required(context(false, 2))?, limits)?;
    let goose_id = fields
        .optional(context(false, 3))?
        .map(|tlv| visible(tlv, limits))
        .transpose()?;
    let timestamp_tlv = fields.required(context(false, 4))?;
    let timestamp =
        <&[u8; 8]>::try_from(timestamp_tlv.value).map_err(|_| ApduError::InvalidUtcTime)?;
    let state_number = unsigned(fields.required(context(false, 5))?)?;
    let sequence_number = unsigned(fields.required(context(false, 6))?)?;
    let simulation = fields
        .optional(context(false, 7))?
        .map(|value| decode_bool(value.value))
        .transpose()?
        .unwrap_or(false);
    let configuration_revision = unsigned(fields.required(context(false, 8))?)?;
    let needs_commissioning = fields
        .optional(context(false, 9))?
        .map(|value| decode_bool(value.value))
        .transpose()?
        .unwrap_or(false);
    let data_entry_count = unsigned(fields.required(context(false, 10))?)?;
    let all_data = fields.required(context(true, 11))?.value;
    if all_data.len() > limits.max_data_octets {
        return Err(ApduError::ResourceLimit(limits.max_data_octets));
    }
    let actual_count = count_tlvs(all_data, limits)?;
    if actual_count != usize::try_from(data_entry_count).map_err(|_| ApduError::EntryCount)? {
        return Err(ApduError::EntryCount);
    }
    let security = fields.optional(context(false, 12))?.map(|tlv| tlv.value);
    fields.finish()?;
    Ok(GoosePdu {
        control_block_reference,
        time_allowed_to_live_ms,
        data_set,
        goose_id,
        timestamp,
        state_number,
        sequence_number,
        simulation,
        configuration_revision,
        needs_commissioning,
        data_entry_count,
        all_data,
        security,
    })
}

/// Encodes one GOOSE APDU into caller-owned storage.
///
/// # Errors
///
/// Returns [`ApduError`] for invalid values/counts, resource limits, or output capacity.
pub fn encode_goose_apdu(
    pdu: GoosePdu<'_>,
    output: &mut [u8],
    limits: ApduLimits,
) -> Result<usize, ApduError> {
    validate_goose_for_encode(pdu, limits)?;
    let contents = goose_contents_len(pdu)?;
    let required = encoded_len(contents)?;
    prepare_output(output, required, limits)?;
    let mut writer = Writer::new(output);
    writer.header(0x61, contents)?;
    writer.field(0x80, pdu.control_block_reference.as_bytes())?;
    writer.unsigned(0x81, pdu.time_allowed_to_live_ms)?;
    writer.field(0x82, pdu.data_set.as_bytes())?;
    if let Some(goose_id) = pdu.goose_id {
        writer.field(0x83, goose_id.as_bytes())?;
    }
    writer.field(0x84, pdu.timestamp)?;
    writer.unsigned(0x85, pdu.state_number)?;
    writer.unsigned(0x86, pdu.sequence_number)?;
    writer.boolean(0x87, pdu.simulation)?;
    writer.unsigned(0x88, pdu.configuration_revision)?;
    writer.boolean(0x89, pdu.needs_commissioning)?;
    writer.unsigned(0x8a, pdu.data_entry_count)?;
    writer.field(0xab, pdu.all_data)?;
    if let Some(security) = pdu.security {
        writer.field(0x8c, security)?;
    }
    Ok(writer.position)
}

impl fmt::Debug for SampledValuesAsdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SampledValuesAsdu")
            .field("sample_count", &self.sample_count)
            .field("configuration_revision", &self.configuration_revision)
            .field("synchronization", &self.synchronization)
            .field("sample_rate", &self.sample_rate)
            .field("sample_mode", &self.sample_mode)
            .field("sample_len", &self.sample.len())
            .finish_non_exhaustive()
    }
}

/// Borrowed decoded SV ASDU.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SampledValuesAsdu<'a> {
    /// Stream identifier.
    pub stream_id: &'a str,
    /// Optional data-set reference.
    pub data_set: Option<&'a str>,
    /// `smpCnt`.
    pub sample_count: u16,
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Optional IEC UTC reference time.
    pub reference_time: Option<&'a [u8; 8]>,
    /// Clock synchronization state.
    pub synchronization: SampleSynchronization,
    /// Optional sample rate.
    pub sample_rate: Option<u16>,
    /// Raw sample bytes.
    pub sample: &'a [u8],
    /// Optional sample mode.
    pub sample_mode: Option<u16>,
}

impl<'a> SampledValuesAsdu<'a> {
    /// Converts wire metadata to subscriber state-machine input.
    #[must_use]
    pub fn message(&self) -> SampledValuesMessage<'a> {
        SampledValuesMessage {
            sample_count: self.sample_count,
            configuration_revision: self.configuration_revision,
            reference_time_ns: self.reference_time.map(|value| utc_time_ns(*value)),
            synchronization: self.synchronization,
            sample: self.sample,
        }
    }
}

/// Explicit SV numeric field profile; no heuristic format detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SvNumericEncoding {
    /// Historical API behavior: nonnegative canonical BER integers.
    BerInteger,
    /// Unsigned network-order fields: counters/rate/mode 2, revision 4, sync 1 byte.
    /// Explicit interoperability profile; normative verification remains PROVISIONAL.
    FixedWidth,
    /// Fixed-width fields with a one-byte smpMod for peers that require it.
    FixedWidthMode8,
}
impl SvNumericEncoding {
    const fn sample_mode_width(self) -> usize {
        match self {
            Self::FixedWidthMode8 => 1,
            _ => 2,
        }
    }

    fn read(self, tlv: Tlv<'_>, width: usize) -> Result<u32, ApduError> {
        if self == Self::BerInteger {
            return unsigned(tlv);
        }
        if tlv.value.len() != width {
            return Err(ApduError::InvalidUnsigned);
        }
        Ok(tlv
            .value
            .iter()
            .fold(0, |value, byte| (value << 8) | u32::from(*byte)))
    }
    fn length(self, value: u32, width: usize) -> usize {
        if self == Self::BerInteger {
            unsigned_len(value)
        } else {
            width
        }
    }
    fn write(
        self,
        writer: &mut Writer<'_>,
        tag: u8,
        value: u32,
        width: usize,
    ) -> Result<(), ApduError> {
        if self == Self::BerInteger {
            writer.unsigned(tag, value)
        } else {
            writer.field(tag, &value.to_be_bytes()[4 - width..])
        }
    }
}

impl fmt::Debug for SampledValuesPdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SampledValuesPdu")
            .field("asdu_count", &self.asdu_count)
            .field("encoding", &self.encoding)
            .field("encoded_asdus_len", &self.encoded_asdus.len())
            .finish_non_exhaustive()
    }
}

/// Borrowed decoded SV PDU containing encoded ASDUs.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SampledValuesPdu<'a> {
    /// Declared number of ASDUs.
    pub asdu_count: u32,
    encoded_asdus: &'a [u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
}

impl<'a> SampledValuesPdu<'a> {
    /// Iterate over the samples together with their optional eight-octet clock identity.
    pub fn asdus_with_gm_identity(
        &self,
    ) -> impl Iterator<Item = Result<SvClockAsdu<'a>, ApduError>> {
        let mut rows = self.asdus();
        core::iter::from_fn(move || rows.next_clock_asdu())
    }
    /// Iterates decoded ASDUs without allocation.
    #[must_use]
    pub const fn asdus(&self) -> SampledValuesAsdus<'a> {
        SampledValuesAsdus {
            remaining: self.encoded_asdus,
            limits: self.limits,
            encoding: self.encoding,
            failed: false,
        }
    }
}

impl fmt::Debug for SampledValuesAsdus<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SampledValuesAsdus")
            .field("remaining_len", &self.remaining.len())
            .field("encoding", &self.encoding)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

/// Borrowed fused SV ASDU iterator.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone)]
pub struct SampledValuesAsdus<'a> {
    remaining: &'a [u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
    failed: bool,
}

impl<'a> Iterator for SampledValuesAsdus<'a> {
    type Item = Result<SampledValuesAsdu<'a>, ApduError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_clock_asdu().map(|row| row.map(|row| row.asdu))
    }
}

/// One SV ASDU and its optional PTP grandmaster identity. All packet data is borrowed.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SvClockAsdu<'a> {
    /// Sample and its ordinary metadata.
    pub asdu: SampledValuesAsdu<'a>,
    /// Eight octets in network order when the publisher supplies a grandmaster identity.
    pub gm_identity: Option<&'a [u8; 8]>,
}

impl fmt::Debug for SvClockAsdu<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SvClockAsdu")
            .field("asdu", &self.asdu)
            .field("has_gm_identity", &self.gm_identity.is_some())
            .finish()
    }
}

impl<'a> SampledValuesAsdus<'a> {
    fn next_clock_asdu(&mut self) -> Option<Result<SvClockAsdu<'a>, ApduError>> {
        if self.failed || self.remaining.is_empty() {
            return None;
        }
        let (tlv, remainder) = match decode_one(self.remaining, self.limits) {
            Ok(value) => value,
            Err(error) => {
                self.failed = true;
                return Some(Err(error));
            }
        };
        self.remaining = remainder;
        match decode_sv_asdu_tlv(tlv, self.limits, self.encoding) {
            Ok(asdu) => Some(Ok(asdu)),
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

impl core::iter::FusedIterator for SampledValuesAsdus<'_> {}

/// Decodes one complete strict SV APDU without allocation.
///
/// # Errors
///
/// Returns [`ApduError`] for BER, schema-order, ASDU-count, or resource violations.
pub fn decode_sampled_values_apdu(
    input: &[u8],
    limits: ApduLimits,
) -> Result<SampledValuesPdu<'_>, ApduError> {
    decode_sampled_values_apdu_with_encoding(input, limits, SvNumericEncoding::BerInteger)
}

/// Decode SV with an explicit numeric profile, preserving the historical default API.
/// # Errors
/// Invalid BER, field widths, field order, counts, values or configured budgets.
pub fn decode_sampled_values_apdu_with_encoding(
    input: &[u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
) -> Result<SampledValuesPdu<'_>, ApduError> {
    decode_sv_rows(input, limits, encoding, false).map(|(_, pdu)| pdu)
}

/// Read the experimental IEC 62351-6 SV security timestamp and all ASDUs.
/// Only call after verifying the outer MAC. This parser does not verify time or freshness.
/// # Errors
/// Missing or malformed security field, invalid ASDUs, counts or resource limits.
pub fn decode_timestamped_sv(
    input: &[u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
) -> Result<([u8; 8], SampledValuesPdu<'_>), ApduError> {
    let (time, pdu) = decode_sv_rows(input, limits, encoding, true)?;
    Ok((time.ok_or(ApduError::InvalidUtcTime)?, pdu))
}

fn decode_sv_rows(
    input: &[u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
    secured: bool,
) -> Result<(Option<[u8; 8]>, SampledValuesPdu<'_>), ApduError> {
    validate_limits(input, limits)?;
    let outer = complete_outer(input, SV_OUTER, limits)?;
    let mut fields = Fields::new(outer.value, limits);
    let asdu_count = unsigned(fields.required(context(false, 0))?)?;
    let timestamp = if secured {
        let security = fields.required(context(true, 1))?.value;
        let [0xa0, 10, 0x80, 8, time @ ..] = security else {
            return Err(ApduError::UnexpectedTag);
        };
        Some(<[u8; 8]>::try_from(time).map_err(|_| ApduError::InvalidUtcTime)?)
    } else {
        None
    };
    let encoded_asdus = fields.required(context(true, 2))?.value;
    fields.finish()?;
    let actual = count_tagged_tlvs(encoded_asdus, SEQUENCE, limits)?;
    if actual != usize::try_from(asdu_count).map_err(|_| ApduError::AsduCount)? {
        return Err(ApduError::AsduCount);
    }
    if actual == 0 || actual > limits.max_entries {
        return Err(ApduError::ResourceLimit(limits.max_entries));
    }
    let pdu = SampledValuesPdu {
        asdu_count,
        encoded_asdus,
        limits,
        encoding,
    };
    for asdu in pdu.asdus() {
        asdu?;
    }
    Ok((timestamp, pdu))
}

/// Encodes one ASDU as a complete SV APDU into caller-owned storage.
///
/// # Errors
///
/// Returns [`ApduError`] for value/resource or output-capacity violations.
pub fn encode_sampled_values_apdu(
    asdu: SampledValuesAsdu<'_>,
    output: &mut [u8],
    limits: ApduLimits,
) -> Result<usize, ApduError> {
    encode_sampled_values_asdus(&[asdu], output, limits)
}

/// Encode a bounded multi-ASDU SV packet without heap allocation.
/// All lengths and values are checked before writing to the caller buffer.
/// # Errors
/// Empty/excessive ASDU count, invalid field, arithmetic overflow or insufficient output.
pub fn encode_sampled_values_asdus(
    asdus: &[SampledValuesAsdu<'_>],
    output: &mut [u8],
    limits: ApduLimits,
) -> Result<usize, ApduError> {
    encode_sampled_values_asdus_with_encoding(asdus, output, limits, SvNumericEncoding::BerInteger)
}

/// Encode SV with an explicit numeric profile; validate the entire PDU before writing.
/// # Errors
/// Invalid fields/counts/budgets, arithmetic overflow or insufficient output capacity.
pub fn encode_sampled_values_asdus_with_encoding(
    asdus: &[SampledValuesAsdu<'_>],
    output: &mut [u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
) -> Result<usize, ApduError> {
    encode_sv_rows(
        asdus.iter().map(|&asdu| SvClockAsdu {
            asdu,
            gm_identity: None,
        }),
        output,
        limits,
        encoding,
        None,
    )
}

/// Encode ASDUs with optional grandmaster identities in caller-owned storage.
/// # Errors
/// As for the ordinary multi-ASDU encoder, all rows must fit before writing begins.
pub fn encode_sv_clock_asdus(
    asdus: &[SvClockAsdu<'_>],
    output: &mut [u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
) -> Result<usize, ApduError> {
    encode_sv_rows(asdus.iter().copied(), output, limits, encoding, None)
}

/// Include a separate send timestamp in SavPdu.security before authenticating the APDU.
/// The caller supplies an accurate UTC timestamp and must protect the resulting bytes.
/// # Errors
/// Invalid ASDU or insufficient output capacity. No partial sample is written.
pub fn encode_timestamped_sv(
    asdus: &[SvClockAsdu<'_>],
    timestamp: &[u8; 8],
    output: &mut [u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
) -> Result<usize, ApduError> {
    encode_sv_rows(
        asdus.iter().copied(),
        output,
        limits,
        encoding,
        Some(timestamp),
    )
}

fn encode_sv_rows<'a>(
    asdus: impl ExactSizeIterator<Item = SvClockAsdu<'a>> + Clone,
    output: &mut [u8],
    limits: ApduLimits,
    encoding: SvNumericEncoding,
    timestamp: Option<&[u8; 8]>,
) -> Result<usize, ApduError> {
    if asdus.len() == 0 || asdus.len() > limits.max_entries {
        return Err(ApduError::AsduCount);
    }
    let count = u32::try_from(asdus.len()).map_err(|_| ApduError::AsduCount)?;
    let mut contents = 0usize;
    for row in asdus.clone() {
        validate_sv_for_encode(row.asdu, limits)?;
        contents = contents
            .checked_add(encoded_len(sv_asdu_contents_len(row, encoding)?)?)
            .ok_or(ApduError::LengthOverflow)?;
    }
    let outer = encoded_len(unsigned_len(count))?
        .checked_add(encoded_len(contents)?)
        .and_then(|n| n.checked_add(if timestamp.is_some() { 14 } else { 0 }))
        .ok_or(ApduError::LengthOverflow)?;
    prepare_output(output, encoded_len(outer)?, limits)?;
    let mut writer = Writer::new(output);
    writer.header(0x60, outer)?;
    writer.unsigned(0x80, count)?;
    if let Some(time) = timestamp {
        writer.header(0xa1, 12)?;
        writer.header(0xa0, 10)?;
        writer.field(0x80, time)?;
    }
    writer.header(0xa2, contents)?;
    for row in asdus {
        let asdu = row.asdu;
        let asdu_contents = sv_asdu_contents_len(row, encoding)?;
        writer.header(0x30, asdu_contents)?;
        writer.field(0x80, asdu.stream_id.as_bytes())?;
        if let Some(data_set) = asdu.data_set {
            writer.field(0x81, data_set.as_bytes())?;
        }
        encoding.write(&mut writer, 0x82, u32::from(asdu.sample_count), 2)?;
        encoding.write(&mut writer, 0x83, asdu.configuration_revision, 4)?;
        if let Some(reference_time) = asdu.reference_time {
            writer.field(0x84, reference_time)?;
        }
        encoding.write(&mut writer, 0x85, u32::from(asdu.synchronization.code()), 1)?;
        if let Some(sample_rate) = asdu.sample_rate {
            encoding.write(&mut writer, 0x86, u32::from(sample_rate), 2)?;
        }
        writer.field(0x87, asdu.sample)?;
        if let Some(sample_mode) = asdu.sample_mode {
            encoding.write(
                &mut writer,
                0x88,
                u32::from(sample_mode),
                encoding.sample_mode_width(),
            )?;
        }
        if let Some(identity) = row.gm_identity {
            writer.field(0x89, identity)?;
        }
    }
    Ok(writer.position)
}

/// Builds an encodable one-ASDU view from an allocation-free publisher result.
#[must_use]
pub const fn asdu_from_publication<'a>(
    stream_id: &'a str,
    publication: SampledValuesPublication<'a>,
) -> SampledValuesAsdu<'a> {
    SampledValuesAsdu {
        stream_id,
        data_set: None,
        sample_count: publication.sample_count,
        configuration_revision: publication.configuration_revision,
        reference_time: None,
        synchronization: publication.synchronization,
        sample_rate: None,
        sample: publication.sample,
        sample_mode: None,
    }
}

fn decode_sv_asdu_tlv(
    tlv: Tlv<'_>,
    limits: ApduLimits,
    encoding: SvNumericEncoding,
) -> Result<SvClockAsdu<'_>, ApduError> {
    require_tag(tlv, SEQUENCE)?;
    let mut fields = Fields::new(tlv.value, limits);
    let stream_id = visible(fields.required(context(false, 0))?, limits)?;
    let data_set = fields
        .optional(context(false, 1))?
        .map(|value| visible(value, limits))
        .transpose()?;
    let sample_count = u16::try_from(encoding.read(fields.required(context(false, 2))?, 2)?)
        .map_err(|_| ApduError::InvalidUnsigned)?;
    let configuration_revision = encoding.read(fields.required(context(false, 3))?, 4)?;
    let reference_time = fields
        .optional(context(false, 4))?
        .map(|value| <&[u8; 8]>::try_from(value.value).map_err(|_| ApduError::InvalidUtcTime))
        .transpose()?;
    let synchronization =
        decode_synchronization(encoding.read(fields.required(context(false, 5))?, 1)?)?;
    let sample_rate = fields
        .optional(context(false, 6))?
        .map(|value| {
            u16::try_from(encoding.read(value, 2)?).map_err(|_| ApduError::InvalidUnsigned)
        })
        .transpose()?;
    let sample = fields.required(context(false, 7))?.value;
    if sample.len() > limits.max_data_octets {
        return Err(ApduError::ResourceLimit(limits.max_data_octets));
    }
    let sample_mode = fields
        .optional(context(false, 8))?
        .map(|value| {
            u16::try_from(encoding.read(value, encoding.sample_mode_width())?)
                .map_err(|_| ApduError::InvalidUnsigned)
        })
        .transpose()?;
    let gm_identity = fields
        .optional(context(false, 9))?
        .map(|field| {
            field
                .value
                .try_into()
                .map_err(|_| ApduError::InvalidGmIdentity)
        })
        .transpose()?;
    fields.finish()?;
    Ok(SvClockAsdu {
        gm_identity,
        asdu: SampledValuesAsdu {
            stream_id,
            data_set,
            sample_count,
            configuration_revision,
            reference_time,
            synchronization,
            sample_rate,
            sample,
            sample_mode,
        },
    })
}

struct Fields<'a> {
    remaining: &'a [u8],
    lookahead: Option<Tlv<'a>>,
    limits: ApduLimits,
}

impl<'a> Fields<'a> {
    const fn new(input: &'a [u8], limits: ApduLimits) -> Self {
        Self {
            remaining: input,
            lookahead: None,
            limits,
        }
    }

    fn required(&mut self, tag: Tag) -> Result<Tlv<'a>, ApduError> {
        let value = self.take()?.ok_or(ApduError::FieldOrder)?;
        require_tag(value, tag)
    }

    fn optional(&mut self, tag: Tag) -> Result<Option<Tlv<'a>>, ApduError> {
        if self.lookahead.is_none() && !self.remaining.is_empty() {
            let (value, remainder) = decode_one(self.remaining, self.limits)?;
            self.remaining = remainder;
            self.lookahead = Some(value);
        }
        if self.lookahead.is_some_and(|value| value.tag == tag) {
            Ok(self.lookahead.take())
        } else {
            Ok(None)
        }
    }

    fn take(&mut self) -> Result<Option<Tlv<'a>>, ApduError> {
        if let Some(value) = self.lookahead.take() {
            return Ok(Some(value));
        }
        if self.remaining.is_empty() {
            return Ok(None);
        }
        let (value, remainder) = decode_one(self.remaining, self.limits)?;
        self.remaining = remainder;
        Ok(Some(value))
    }

    fn finish(mut self) -> Result<(), ApduError> {
        if self.take()?.is_some() {
            Err(ApduError::FieldOrder)
        } else {
            Ok(())
        }
    }
}

struct Writer<'a> {
    output: &'a mut [u8],
    position: usize,
}

impl<'a> Writer<'a> {
    const fn new(output: &'a mut [u8]) -> Self {
        Self {
            output,
            position: 0,
        }
    }

    fn header(&mut self, identifier: u8, length: usize) -> Result<(), ApduError> {
        self.byte(identifier)?;
        if length < 128 {
            self.byte(u8::try_from(length).map_err(|_| ApduError::LengthOverflow)?)
        } else {
            let bytes = length.to_be_bytes();
            let first = bytes
                .iter()
                .position(|value| *value != 0)
                .ok_or(ApduError::LengthOverflow)?;
            let count = bytes.len() - first;
            self.byte(0x80 | u8::try_from(count).map_err(|_| ApduError::LengthOverflow)?)?;
            self.bytes(&bytes[first..])
        }
    }

    fn field(&mut self, identifier: u8, value: &[u8]) -> Result<(), ApduError> {
        self.header(identifier, value.len())?;
        self.bytes(value)
    }

    fn unsigned(&mut self, identifier: u8, value: u32) -> Result<(), ApduError> {
        let (bytes, start) = unsigned_bytes(value);
        self.field(identifier, &bytes[start..])
    }

    fn boolean(&mut self, identifier: u8, value: bool) -> Result<(), ApduError> {
        self.field(identifier, &[if value { 0xff } else { 0 }])
    }

    fn byte(&mut self, value: u8) -> Result<(), ApduError> {
        let slot = self
            .output
            .get_mut(self.position)
            .ok_or(ApduError::OutputTooSmall(self.position + 1))?;
        *slot = value;
        self.position += 1;
        Ok(())
    }

    fn bytes(&mut self, value: &[u8]) -> Result<(), ApduError> {
        let end = self
            .position
            .checked_add(value.len())
            .ok_or(ApduError::LengthOverflow)?;
        let output = self
            .output
            .get_mut(self.position..end)
            .ok_or(ApduError::OutputTooSmall(end))?;
        output.copy_from_slice(value);
        self.position = end;
        Ok(())
    }
}

fn validate_limits(input: &[u8], limits: ApduLimits) -> Result<(), ApduError> {
    if limits.max_apdu_octets == 0
        || limits.max_string_octets == 0
        || limits.max_entries == 0
        || limits.max_data_octets == 0
    {
        return Err(ApduError::ResourceLimit(0));
    }
    if input.len() > limits.max_apdu_octets {
        return Err(ApduError::ResourceLimit(limits.max_apdu_octets));
    }
    Ok(())
}

fn complete_outer(input: &[u8], tag: Tag, limits: ApduLimits) -> Result<Tlv<'_>, ApduError> {
    // The application envelope and allData/ASDU collection are not Data nesting levels.
    let (outer, remainder) = decode_at_depth(input, limits, DATA_DEPTH + 2)?;
    if !remainder.is_empty() {
        return Err(ApduError::FieldOrder);
    }
    require_tag(outer, tag)
}

// Original bounded raw Data profile, shared by encoding and decoding. Wrappers have
// separately accounted framing levels; increasing payload bytes never increases recursion.
const DATA_DEPTH: usize = 8;
fn decode_one(input: &[u8], limits: ApduLimits) -> Result<(Tlv<'_>, &[u8]), ApduError> {
    decode_at_depth(input, limits, DATA_DEPTH + 1)
}
fn decode_at_depth(
    input: &[u8],
    limits: ApduLimits,
    depth: usize,
) -> Result<(Tlv<'_>, &[u8]), ApduError> {
    decode_tlv_with_limits(
        input,
        DecodePolicy::Strict,
        DecodeLimits {
            max_depth: depth,
            max_value_len: limits.max_apdu_octets,
        },
    )
    .map_err(ApduError::Ber)
}

const fn context(constructed: bool, number: u32) -> Tag {
    Tag::new(Class::ContextSpecific, constructed, number)
}

fn require_tag(tlv: Tlv<'_>, tag: Tag) -> Result<Tlv<'_>, ApduError> {
    if tlv.tag == tag {
        Ok(tlv)
    } else {
        Err(ApduError::UnexpectedTag)
    }
}

fn visible(tlv: Tlv<'_>, limits: ApduLimits) -> Result<&str, ApduError> {
    if tlv.value.is_empty() || tlv.value.len() > limits.max_string_octets || !tlv.value.is_ascii() {
        return Err(ApduError::InvalidString);
    }
    core::str::from_utf8(tlv.value).map_err(|_| ApduError::InvalidString)
}

fn unsigned(tlv: Tlv<'_>) -> Result<u32, ApduError> {
    let value = tlv.value;
    if value.is_empty() || value.len() > 5 || value[0] & 0x80 != 0 {
        return Err(ApduError::InvalidUnsigned);
    }
    if value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0 {
        return Err(ApduError::InvalidUnsigned);
    }
    let mut result = 0u32;
    for byte in value.iter().copied().skip(usize::from(value[0] == 0)) {
        result = result
            .checked_mul(256)
            .and_then(|current| current.checked_add(u32::from(byte)))
            .ok_or(ApduError::InvalidUnsigned)?;
    }
    Ok(result)
}

fn count_tlvs(mut input: &[u8], limits: ApduLimits) -> Result<usize, ApduError> {
    let mut count = 0usize;
    while !input.is_empty() {
        let (_, remainder) = decode_at_depth(input, limits, DATA_DEPTH)?;
        count = count.checked_add(1).ok_or(ApduError::LengthOverflow)?;
        if count > limits.max_entries {
            return Err(ApduError::ResourceLimit(limits.max_entries));
        }
        input = remainder;
    }
    Ok(count)
}

fn count_tagged_tlvs(mut input: &[u8], tag: Tag, limits: ApduLimits) -> Result<usize, ApduError> {
    let mut count = 0usize;
    while !input.is_empty() {
        let (value, remainder) = decode_one(input, limits)?;
        require_tag(value, tag)?;
        count += 1;
        if count > limits.max_entries {
            return Err(ApduError::ResourceLimit(limits.max_entries));
        }
        input = remainder;
    }
    Ok(count)
}

fn validate_goose_for_encode(pdu: GoosePdu<'_>, limits: ApduLimits) -> Result<(), ApduError> {
    validate_limits(&[], limits)?;
    for value in [pdu.control_block_reference, pdu.data_set] {
        validate_string(value, limits)?;
    }
    if let Some(value) = pdu.goose_id {
        validate_string(value, limits)?;
    }
    if pdu.all_data.len() > limits.max_data_octets {
        return Err(ApduError::ResourceLimit(limits.max_data_octets));
    }
    if count_tlvs(pdu.all_data, limits)?
        != usize::try_from(pdu.data_entry_count).map_err(|_| ApduError::EntryCount)?
    {
        return Err(ApduError::EntryCount);
    }
    Ok(())
}

fn validate_sv_for_encode(
    asdu: SampledValuesAsdu<'_>,
    limits: ApduLimits,
) -> Result<(), ApduError> {
    validate_limits(&[], limits)?;
    validate_string(asdu.stream_id, limits)?;
    if let Some(value) = asdu.data_set {
        validate_string(value, limits)?;
    }
    if asdu.sample.len() > limits.max_data_octets {
        return Err(ApduError::ResourceLimit(limits.max_data_octets));
    }
    Ok(())
}

fn validate_string(value: &str, limits: ApduLimits) -> Result<(), ApduError> {
    if value.is_empty() || value.len() > limits.max_string_octets || !value.is_ascii() {
        Err(ApduError::InvalidString)
    } else {
        Ok(())
    }
}

fn prepare_output(output: &[u8], required: usize, limits: ApduLimits) -> Result<(), ApduError> {
    if required > limits.max_apdu_octets {
        Err(ApduError::ResourceLimit(limits.max_apdu_octets))
    } else if output.len() < required {
        Err(ApduError::OutputTooSmall(required))
    } else {
        Ok(())
    }
}

fn goose_contents_len(pdu: GoosePdu<'_>) -> Result<usize, ApduError> {
    let mut total = 0usize;
    for length in [
        pdu.control_block_reference.len(),
        unsigned_len(pdu.time_allowed_to_live_ms),
        pdu.data_set.len(),
    ] {
        total = add_field(total, length)?;
    }
    if let Some(value) = pdu.goose_id {
        total = add_field(total, value.len())?;
    }
    total = add_field(total, 8)?;
    for length in [
        unsigned_len(pdu.state_number),
        unsigned_len(pdu.sequence_number),
        1,
        unsigned_len(pdu.configuration_revision),
        1,
        unsigned_len(pdu.data_entry_count),
        pdu.all_data.len(),
    ] {
        total = add_field(total, length)?;
    }
    if let Some(value) = pdu.security {
        total = add_field(total, value.len())?;
    }
    Ok(total)
}

fn sv_asdu_contents_len(
    row: SvClockAsdu<'_>,
    encoding: SvNumericEncoding,
) -> Result<usize, ApduError> {
    let asdu = row.asdu;
    let mut total = add_field(0, asdu.stream_id.len())?;
    if let Some(value) = asdu.data_set {
        total = add_field(total, value.len())?;
    }
    total = add_field(total, encoding.length(u32::from(asdu.sample_count), 2))?;
    total = add_field(total, encoding.length(asdu.configuration_revision, 4))?;
    if asdu.reference_time.is_some() {
        total = add_field(total, 8)?;
    }
    total = add_field(
        total,
        encoding.length(u32::from(asdu.synchronization.code()), 1),
    )?;
    if let Some(value) = asdu.sample_rate {
        total = add_field(total, encoding.length(u32::from(value), 2))?;
    }
    total = add_field(total, asdu.sample.len())?;
    if let Some(value) = asdu.sample_mode {
        let width = encoding.sample_mode_width();
        if width == 1 && u8::try_from(value).is_err() {
            return Err(ApduError::InvalidUnsigned);
        }
        total = add_field(total, encoding.length(u32::from(value), width))?;
    }
    if row.gm_identity.is_some() {
        total = add_field(total, 8)?;
    }
    Ok(total)
}

fn add_field(total: usize, value_len: usize) -> Result<usize, ApduError> {
    total
        .checked_add(encoded_len(value_len)?)
        .ok_or(ApduError::LengthOverflow)
}

fn encoded_len(value_len: usize) -> Result<usize, ApduError> {
    1usize
        .checked_add(length_octets(value_len)?)
        .and_then(|value| value.checked_add(value_len))
        .ok_or(ApduError::LengthOverflow)
}

fn length_octets(value: usize) -> Result<usize, ApduError> {
    if value < 128 {
        Ok(1)
    } else {
        let bits = usize::BITS - value.leading_zeros();
        usize::try_from(bits.div_ceil(8))
            .map(|bytes| bytes + 1)
            .map_err(|_| ApduError::LengthOverflow)
    }
}

fn unsigned_len(value: u32) -> usize {
    let (bytes, start) = unsigned_bytes(value);
    bytes.len() - start
}

fn unsigned_bytes(value: u32) -> ([u8; 5], usize) {
    let raw = value.to_be_bytes();
    let mut output = [0u8; 5];
    output[1..].copy_from_slice(&raw);
    let mut start = 1;
    while start < 4 && output[start] == 0 && output[start + 1] & 0x80 == 0 {
        start += 1;
    }
    if output[start] & 0x80 != 0 {
        start -= 1;
    }
    (output, start)
}

fn decode_synchronization(value: u32) -> Result<SampleSynchronization, ApduError> {
    u8::try_from(value)
        .ok()
        .and_then(SampleSynchronization::from_code)
        .ok_or(ApduError::Synchronization)
}

fn utc_time_ns(value: [u8; 8]) -> u64 {
    let seconds = u64::from(u32::from_be_bytes([value[0], value[1], value[2], value[3]]));
    let fraction = u64::from(u32::from_be_bytes([0, value[4], value[5], value[6]]));
    seconds * 1_000_000_000 + ((fraction * 1_000_000_000) >> 24)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UTC: [u8; 8] = [0, 0, 0, 1, 0x80, 0, 0, 0];
    const GOOSE_DEFAULT_FALSE_VECTOR: [u8; 38] = [
        0x61, 0x24, 0x80, 0x01, b'g', 0x81, 0x01, 0x01, 0x82, 0x01, b'd', 0x84, 0x08, 0, 0, 0, 0,
        0, 0, 0, 0, 0x85, 0x01, 0x01, 0x86, 0x01, 0x00, 0x88, 0x01, 0x01, 0x8a, 0x01, 0x01, 0xab,
        0x03, 0x83, 0x01, 0xff,
    ];
    const SV_ONE_ASDU_VECTOR: [u8; 25] = [
        0x60, 0x17, 0x80, 0x01, 0x01, 0xa2, 0x12, 0x30, 0x10, 0x80, 0x01, b'x', 0x82, 0x01, 0x00,
        0x83, 0x01, 0x01, 0x85, 0x01, 0x00, 0x87, 0x02, 0xaa, 0xbb,
    ];

    #[test]
    fn goose_data_nesting_boundary_excludes_the_two_application_wrappers() {
        let mut data = [0_u8; 32];
        data[..3].copy_from_slice(&[0x85, 1, 42]);
        let mut length = 3;
        for nesting in 0..=9 {
            let base =
                decode_goose_apdu(&GOOSE_DEFAULT_FALSE_VECTOR, ApduLimits::default()).unwrap();
            let pdu = GoosePdu {
                all_data: &data[..length],
                ..base
            };
            let mut output = [0xa5; 256];
            let encoded = encode_goose_apdu(pdu, &mut output, ApduLimits::default());
            assert_eq!(encoded.is_ok(), nesting <= 8);
            if let Ok(n) = encoded {
                assert_eq!(
                    decode_goose_apdu(&output[..n], ApduLimits::default())
                        .unwrap()
                        .all_data,
                    &data[..length]
                );
            } else {
                assert!(output.iter().all(|b| *b == 0xa5));
            }
            if nesting == 9 {
                let tag = GOOSE_DEFAULT_FALSE_VECTOR
                    .iter()
                    .rposition(|b| *b == 0xab)
                    .unwrap();
                output[..=tag].copy_from_slice(&GOOSE_DEFAULT_FALSE_VECTOR[..=tag]);
                output[tag + 1] = u8::try_from(length).unwrap();
                output[tag + 2..tag + 2 + length].copy_from_slice(&data[..length]);
                let total = tag + 2 + length;
                output[1] = u8::try_from(total - 2).unwrap();
                assert_eq!(
                    decode_goose_apdu(&output[..total], ApduLimits::default()),
                    Err(ApduError::Ber(DecodeError::NestingLimitExceeded))
                );
            }
            data.copy_within(..length, 2);
            data[0] = 0xa2;
            data[1] = u8::try_from(length).unwrap();
            length += 2;
        }
    }

    #[test]
    fn decodes_fixed_goose_default_false_vector() {
        let decoded = decode_goose_apdu(&GOOSE_DEFAULT_FALSE_VECTOR, ApduLimits::default())
            .expect("fixed vector");
        assert_eq!(decoded.control_block_reference, "g");
        assert!(!decoded.simulation);
        assert!(!decoded.needs_commissioning);
        assert_eq!(decoded.all_data, [0x83, 0x01, 0xff]);
    }

    #[test]
    fn decodes_and_encodes_fixed_single_asdu_vector() {
        let decoded = decode_sampled_values_apdu(&SV_ONE_ASDU_VECTOR, ApduLimits::default())
            .expect("fixed vector");
        let asdu = decoded.asdus().next().expect("ASDU").expect("valid ASDU");
        assert_eq!(asdu.stream_id, "x");
        assert_eq!(asdu.sample, [0xaa, 0xbb]);
        let mut output = [0u8; SV_ONE_ASDU_VECTOR.len()];
        let length =
            encode_sampled_values_apdu(asdu, &mut output, ApduLimits::default()).expect("encode");
        assert_eq!(&output[..length], SV_ONE_ASDU_VECTOR);
    }

    #[test]
    fn goose_round_trips_and_integrates_metadata() {
        let all_data = [0x83, 0x01, 0xff];
        let pdu = GoosePdu {
            control_block_reference: "LD0/LLN0$GO$gcb",
            time_allowed_to_live_ms: 1000,
            data_set: "LD0/LLN0$ds",
            goose_id: Some("trip"),
            timestamp: &UTC,
            state_number: 2,
            sequence_number: 3,
            simulation: false,
            configuration_revision: 4,
            needs_commissioning: false,
            data_entry_count: 1,
            all_data: &all_data,
            security: None,
        };
        let mut output = [0u8; 256];
        let length = encode_goose_apdu(pdu, &mut output, ApduLimits::default()).expect("encode");
        let decoded = decode_goose_apdu(&output[..length], ApduLimits::default()).expect("decode");
        assert_eq!(decoded, pdu);
        assert_eq!(decoded.message().state_number, 2);
        let delivered = crate::runtime::Delivery::Goose(
            GoosePdu {
                security: Some(&[250, 251, 252]),
                ..decoded
            },
            crate::goose::GooseObservation::InitialState,
        );
        let debug = std::format!("{delivered:?}");
        assert!(debug.contains("state_number: 2"));
        assert!(debug.contains("security_present: true"));
        for field in ["LD0", "trip", "timestamp:", "131, 1, 255", "250, 251, 252"] {
            assert!(!debug.contains(field), "{debug}");
        }
    }

    #[test]
    fn sv_round_trips_borrowed_sample_and_integrates_metadata() {
        let asdu = SampledValuesAsdu {
            stream_id: "MU01",
            data_set: Some("MU01$ds"),
            sample_count: 3999,
            configuration_revision: 7,
            reference_time: Some(&UTC),
            synchronization: SampleSynchronization::Global,
            sample_rate: Some(4000),
            sample: &[1, 2, 3, 4],
            sample_mode: Some(0),
        };
        let mut output = [0u8; 256];
        let length =
            encode_sampled_values_apdu(asdu, &mut output, ApduLimits::default()).expect("encode");
        let decoded =
            decode_sampled_values_apdu(&output[..length], ApduLimits::default()).expect("decode");
        assert_eq!(decoded.asdu_count, 1);
        let decoded_asdu = decoded.asdus().next().expect("ASDU").expect("valid ASDU");
        assert_eq!(decoded_asdu, asdu);
        assert_eq!(decoded_asdu.message().sample, [1, 2, 3, 4]);
        assert_eq!(
            decoded_asdu.message().reference_time_ns,
            Some(1_500_000_000)
        );
        let delivered = crate::runtime::Delivery::Sample(
            decoded_asdu,
            crate::sampled_values::SampledValuesObservation::Initial,
        );
        let debug = std::format!(
            "{decoded:#?} {:#?} {delivered:#?} {:#?}",
            decoded.asdus(),
            decoded_asdu.message()
        );
        assert!(debug.contains("asdu_count: 1"));
        assert!(debug.contains("sample_count: 3999"));
        for field in [
            "MU01",
            "reference_time",
            "encoded_asdus:",
            "remaining:",
            "sample:",
        ] {
            assert!(!debug.contains(field), "{debug}");
        }
    }

    #[test]
    fn rejects_count_mismatch_and_nonminimal_unsigned() {
        let invalid_goose = [0x61, 0x06, 0x80, 0x01, b'x', 0x81, 0x01, 0x00];
        assert!(decode_goose_apdu(&invalid_goose, ApduLimits::default()).is_err());
        assert_eq!(
            unsigned(Tlv {
                tag: context(false, 0),
                value: &[0, 1],
                encoded_len: 3
            }),
            Err(ApduError::InvalidUnsigned)
        );
    }
}
