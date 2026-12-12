//! Confirmed MMS request/response envelopes and initial services.
//!
//! Standard baseline: ISO 9506-2:2003, Edition 2.
//! Verification: `PROVISIONAL`.

#[cfg(feature = "alloc")]
use alloc::collections::BTreeMap;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_ber::{
    Class, DecodeError as BerDecodeError, SliceEncodeError, Tag, decode_i64, decode_tlv,
};

mod borrowed;
pub(crate) use borrowed::encode_confirmed_with;
pub use borrowed::{
    BorrowedConfirmedTracker, ConfirmedSliceError, ConfirmedSlot, encode_confirmed_request_into,
    encode_confirmed_response_into, encode_identify_request_into, encode_identify_response_into,
    measure_confirmed_response,
};

const INTEGER: Tag = Tag::new(Class::Universal, false, 2);
const CONFIRMED_REQUEST: Tag = Tag::new(Class::ContextSpecific, true, 0);
const CONFIRMED_RESPONSE: Tag = Tag::new(Class::ContextSpecific, true, 1);
const IDENTIFY_REQUEST: Tag = Tag::new(Class::ContextSpecific, false, 2);
const IDENTIFY_RESPONSE: Tag = Tag::new(Class::ContextSpecific, true, 2);
const VENDOR_NAME: Tag = Tag::new(Class::ContextSpecific, false, 0);
const MODEL_NAME: Tag = Tag::new(Class::ContextSpecific, false, 1);
const REVISION: Tag = Tag::new(Class::ContextSpecific, false, 2);

/// Borrowed confirmed-service payload with its context-specific choice tag.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ConfirmedService<'a> {
    /// Service CHOICE tag number.
    pub tag_number: u32,
    /// Whether the service value uses constructed encoding.
    pub constructed: bool,
    /// Service contents, excluding identifier and length.
    pub contents: &'a [u8],
}

impl fmt::Debug for ConfirmedService<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmedService")
            .field("tag_number", &self.tag_number)
            .field("constructed", &self.constructed)
            .field("contents_len", &self.contents.len())
            .finish_non_exhaustive()
    }
}

/// Generic confirmed request or response envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedPdu<'a> {
    /// Invocation identifier used to correlate a response.
    pub invoke_id: u32,
    /// Selected confirmed MMS service.
    pub service: ConfirmedService<'a>,
}

/// Borrowed Identify response strings.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct IdentifyResponse<'a> {
    /// Vendor name.
    pub vendor_name: &'a [u8],
    /// Model name.
    pub model_name: &'a [u8],
    /// Product revision.
    pub revision: &'a [u8],
}

impl fmt::Debug for IdentifyResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentifyResponse").finish_non_exhaustive()
    }
}

/// Confirmed MMS codec or correlation error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConfirmedError {
    /// BER decoding failed.
    Ber(BerDecodeError),
    /// Encoded size overflow or caller output capacity failure.
    BerSlice(SliceEncodeError),
    /// Caller slot or expired-ID storage is smaller than the complete requirement.
    StorageTooSmall {
        /// Complete required number of slots or expired invocation IDs.
        required: usize,
    },
    /// A configured decoder resource limit was exceeded.
    ResourceLimitExceeded {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        limit: usize,
    },
    /// A mandatory field used an unexpected tag.
    UnexpectedTag {
        /// Required tag.
        expected: Tag,
        /// Received tag.
        actual: Tag,
    },
    /// A mandatory field is absent or trailing data is present.
    MissingField(&'static str),
    /// Invocation identifier is outside the unsigned 32-bit range.
    InvalidInvokeId(i64),
    /// A service tag is not context-specific.
    InvalidServiceTag,
    /// VisibleString contains an octet outside the supported visible ASCII subset.
    InvalidVisibleString,
    /// Invocation identifier is already awaiting a response.
    DuplicateInvokeId(u32),
    /// No outstanding request has this invocation identifier.
    UnknownInvokeId(u32),
    /// Negotiated outstanding-request capacity has been reached.
    OutstandingLimit(usize),
    /// A response arrived at or after the registered deadline.
    DeadlineElapsed(u32),
}

impl fmt::Display for ConfirmedError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ber(error) => error.fmt(formatter),
            Self::BerSlice(error) => error.fmt(formatter),
            Self::StorageTooSmall { required } => {
                write!(formatter, "MMS tracker requires {required} slots")
            }
            Self::ResourceLimitExceeded { resource, limit } => {
                write!(formatter, "MMS {resource} exceeds {limit}")
            }
            Self::UnexpectedTag { expected, actual } => {
                write!(
                    formatter,
                    "unexpected MMS tag {actual:?}, expected {expected:?}"
                )
            }
            Self::MissingField(field) => write!(formatter, "missing MMS field {field}"),
            Self::InvalidInvokeId(value) => write!(formatter, "invalid MMS invoke ID {value}"),
            Self::InvalidServiceTag => formatter.write_str("invalid confirmed-service tag"),
            Self::InvalidVisibleString => formatter.write_str("invalid MMS VisibleString"),
            Self::DuplicateInvokeId(value) => write!(formatter, "duplicate MMS invoke ID {value}"),
            Self::UnknownInvokeId(value) => write!(formatter, "unknown MMS invoke ID {value}"),
            Self::OutstandingLimit(limit) => {
                write!(formatter, "MMS outstanding-request limit {limit} reached")
            }
            Self::DeadlineElapsed(value) => {
                write!(formatter, "MMS invoke ID {value} deadline elapsed")
            }
        }
    }
}

impl Error for ConfirmedError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Ber(error) => Some(error),
            Self::BerSlice(error) => Some(error),
            _ => None,
        }
    }
}

impl From<BerDecodeError> for ConfirmedError {
    fn from(error: BerDecodeError) -> Self {
        Self::Ber(error)
    }
}

#[cfg(feature = "alloc")]
fn encode_confirmed(tag: Tag, pdu: ConfirmedPdu<'_>, output: &mut Vec<u8>) {
    crate::writer::append(output, |writer| {
        borrowed::encode_confirmed(tag, pdu, writer)
    })
    .expect("confirmed MMS encoded size overflow");
}

fn decode_confirmed(input: &[u8], tag: Tag) -> Result<ConfirmedPdu<'_>, ConfirmedError> {
    let (pdu, remainder) = decode_tlv(input)?;
    if pdu.tag != tag {
        return Err(ConfirmedError::UnexpectedTag {
            expected: tag,
            actual: pdu.tag,
        });
    }
    if !remainder.is_empty() {
        return Err(ConfirmedError::MissingField("single confirmed PDU"));
    }
    let (invoke_id, fields) = decode_tlv(pdu.value)?;
    if invoke_id.tag != INTEGER {
        return Err(ConfirmedError::UnexpectedTag {
            expected: INTEGER,
            actual: invoke_id.tag,
        });
    }
    let invoke_id = decode_i64(invoke_id.value)?;
    let invoke_id =
        u32::try_from(invoke_id).map_err(|_| ConfirmedError::InvalidInvokeId(invoke_id))?;
    let (service, fields) = decode_tlv(fields)?;
    if !fields.is_empty() {
        return Err(ConfirmedError::MissingField("single confirmed service"));
    }
    if service.tag.class != Class::ContextSpecific {
        return Err(ConfirmedError::InvalidServiceTag);
    }
    Ok(ConfirmedPdu {
        invoke_id,
        service: ConfirmedService {
            tag_number: service.tag.number,
            constructed: service.tag.constructed,
            contents: service.value,
        },
    })
}

/// Explicit bounds for borrowed confirmed and Identify decoding.
/// Legacy decoders retain their existing unbounded profile; callers can select
/// these limits independently of their incoming transport buffer capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConfirmedDecodeLimits {
    /// Maximum complete PDU bytes.
    pub max_pdu_size: usize,
    /// Maximum service contents bytes.
    pub max_service_size: usize,
    /// Maximum bytes in each Identify VisibleString.
    pub max_identify_string: usize,
}
impl Default for ConfirmedDecodeLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 1024 * 1024,
            max_service_size: 1024 * 1024,
            max_identify_string: 1024,
        }
    }
}
fn decode_confirmed_with_limits(
    input: &[u8],
    tag: Tag,
    limits: ConfirmedDecodeLimits,
) -> Result<ConfirmedPdu<'_>, ConfirmedError> {
    if input.len() > limits.max_pdu_size {
        return Err(ConfirmedError::ResourceLimitExceeded {
            resource: "PDU size",
            limit: limits.max_pdu_size,
        });
    }
    let pdu = decode_confirmed(input, tag)?;
    if pdu.service.contents.len() > limits.max_service_size {
        return Err(ConfirmedError::ResourceLimitExceeded {
            resource: "service size",
            limit: limits.max_service_size,
        });
    }
    Ok(pdu)
}
/// Decode a request with explicit complete-PDU and service byte quotas.
/// # Errors
/// Existing BER/field failures or a configured resource limit.
pub fn decode_confirmed_request_with_limits(
    input: &[u8],
    limits: ConfirmedDecodeLimits,
) -> Result<ConfirmedPdu<'_>, ConfirmedError> {
    decode_confirmed_with_limits(input, CONFIRMED_REQUEST, limits)
}
/// Decode a response with explicit complete-PDU and service byte quotas.
/// # Errors
/// Existing BER/field failures or a configured resource limit.
pub fn decode_confirmed_response_with_limits(
    input: &[u8],
    limits: ConfirmedDecodeLimits,
) -> Result<ConfirmedPdu<'_>, ConfirmedError> {
    decode_confirmed_with_limits(input, CONFIRMED_RESPONSE, limits)
}

/// Encodes a generic Confirmed-RequestPDU.
#[cfg(feature = "alloc")]
pub fn encode_confirmed_request(pdu: ConfirmedPdu<'_>, output: &mut Vec<u8>) {
    encode_confirmed(CONFIRMED_REQUEST, pdu, output);
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_confirmed_request(
    pdu: ConfirmedPdu<'_>,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), SliceEncodeError> {
    crate::writer::append_bounded(output, maximum, |writer| {
        borrowed::encode_confirmed(CONFIRMED_REQUEST, pdu, writer)
    })
}

/// Decodes a generic Confirmed-RequestPDU.
///
/// # Errors
///
/// Returns [`ConfirmedError`] for malformed BER, invalid invocation IDs, or service fields.
pub fn decode_confirmed_request(input: &[u8]) -> Result<ConfirmedPdu<'_>, ConfirmedError> {
    decode_confirmed(input, CONFIRMED_REQUEST)
}

/// Encodes a generic Confirmed-ResponsePDU.
#[cfg(feature = "alloc")]
pub fn encode_confirmed_response(pdu: ConfirmedPdu<'_>, output: &mut Vec<u8>) {
    encode_confirmed(CONFIRMED_RESPONSE, pdu, output);
}

#[cfg(feature = "alloc")]
pub(crate) fn encode_bounded_confirmed_response(
    pdu: ConfirmedPdu<'_>,
    maximum: usize,
    output: &mut Vec<u8>,
) -> Result<(), SliceEncodeError> {
    crate::writer::append_bounded(output, maximum, |writer| {
        borrowed::encode_confirmed(CONFIRMED_RESPONSE, pdu, writer)
    })
}

/// Decodes a generic Confirmed-ResponsePDU.
///
/// # Errors
///
/// Returns [`ConfirmedError`] for malformed BER, invalid invocation IDs, or service fields.
pub fn decode_confirmed_response(input: &[u8]) -> Result<ConfirmedPdu<'_>, ConfirmedError> {
    decode_confirmed(input, CONFIRMED_RESPONSE)
}

/// Encodes an Identify confirmed request.
#[cfg(feature = "alloc")]
pub fn encode_identify_request(invoke_id: u32, output: &mut Vec<u8>) {
    encode_confirmed_request(
        ConfirmedPdu {
            invoke_id,
            service: ConfirmedService {
                tag_number: IDENTIFY_REQUEST.number,
                constructed: false,
                contents: &[],
            },
        },
        output,
    );
}

/// Decodes an Identify confirmed request and returns its invocation identifier.
///
/// # Errors
///
/// Returns [`ConfirmedError`] if the PDU is not an empty Identify request.
pub fn decode_identify_request(input: &[u8]) -> Result<u32, ConfirmedError> {
    let pdu = decode_confirmed_request(input)?;
    if pdu.service.tag_number != IDENTIFY_REQUEST.number
        || pdu.service.constructed
        || !pdu.service.contents.is_empty()
    {
        return Err(ConfirmedError::UnexpectedTag {
            expected: IDENTIFY_REQUEST,
            actual: Tag::new(
                Class::ContextSpecific,
                pdu.service.constructed,
                pdu.service.tag_number,
            ),
        });
    }
    Ok(pdu.invoke_id)
}

fn validate_visible_string(value: &[u8]) -> Result<(), ConfirmedError> {
    if value.iter().all(|octet| (0x20..=0x7e).contains(octet)) {
        Ok(())
    } else {
        Err(ConfirmedError::InvalidVisibleString)
    }
}

/// Encodes an Identify confirmed response atomically.
///
/// # Errors
///
/// Returns [`ConfirmedError`] if any string is outside the supported VisibleString subset.
#[cfg(feature = "alloc")]
pub fn encode_identify_response(
    invoke_id: u32,
    response: IdentifyResponse<'_>,
    output: &mut Vec<u8>,
) -> Result<(), ConfirmedError> {
    encode_bounded_identify_response(invoke_id, response, usize::MAX, output)
}

/// Append the complete Identify response only if it fits the PDU budget.
/// # Errors
/// Invalid fields, size overflow or insufficient PDU budget.
#[cfg(feature = "alloc")]
pub fn encode_bounded_identify_response(
    invoke_id: u32,
    response: IdentifyResponse<'_>,
    maximum_pdu_bytes: usize,
    output: &mut Vec<u8>,
) -> Result<(), ConfirmedError> {
    crate::writer::append_bounded(output, maximum_pdu_bytes, |writer| {
        borrowed::encode_identify(invoke_id, response, writer)
    })
    .map_err(Into::into)
}

/// Decodes an Identify confirmed response.
///
/// # Errors
///
/// Returns [`ConfirmedError`] if the service or its VisibleString fields are malformed.
pub fn decode_identify_response(
    input: &[u8],
) -> Result<(u32, IdentifyResponse<'_>), ConfirmedError> {
    decode_identify_fields(decode_confirmed_response(input)?)
}
/// Decode Identify with complete-PDU, service and per-string byte quotas.
/// # Errors
/// Existing BER/VisibleString failures or a configured resource limit.
pub fn decode_identify_response_with_limits(
    input: &[u8],
    limits: ConfirmedDecodeLimits,
) -> Result<(u32, IdentifyResponse<'_>), ConfirmedError> {
    let (id, response) =
        decode_identify_fields(decode_confirmed_response_with_limits(input, limits)?)?;
    for value in [response.vendor_name, response.model_name, response.revision] {
        if value.len() > limits.max_identify_string {
            return Err(ConfirmedError::ResourceLimitExceeded {
                resource: "Identify string",
                limit: limits.max_identify_string,
            });
        }
    }
    Ok((id, response))
}
fn decode_identify_fields(
    pdu: ConfirmedPdu<'_>,
) -> Result<(u32, IdentifyResponse<'_>), ConfirmedError> {
    let actual = Tag::new(
        Class::ContextSpecific,
        pdu.service.constructed,
        pdu.service.tag_number,
    );
    if actual != IDENTIFY_RESPONSE {
        return Err(ConfirmedError::UnexpectedTag {
            expected: IDENTIFY_RESPONSE,
            actual,
        });
    }
    let (vendor, fields) = decode_tlv(pdu.service.contents)?;
    let (model, fields) = decode_tlv(fields)?;
    let (revision, fields) = decode_tlv(fields)?;
    if vendor.tag != VENDOR_NAME || model.tag != MODEL_NAME || revision.tag != REVISION {
        return Err(ConfirmedError::UnexpectedTag {
            expected: VENDOR_NAME,
            actual: vendor.tag,
        });
    }
    if !fields.is_empty() {
        return Err(ConfirmedError::MissingField("end of Identify response"));
    }
    validate_visible_string(vendor.value)?;
    validate_visible_string(model.value)?;
    validate_visible_string(revision.value)?;
    Ok((
        pdu.invoke_id,
        IdentifyResponse {
            vendor_name: vendor.value,
            model_name: model.value,
            revision: revision.value,
        },
    ))
}

/// Tracks outstanding confirmed requests according to the negotiated limit.
#[cfg(feature = "alloc")]
#[derive(Clone, Debug)]
pub struct ConfirmedTracker {
    max_outstanding: usize,
    pending: BTreeMap<u32, Option<u64>>,
}

#[cfg(feature = "alloc")]
impl ConfirmedTracker {
    /// Creates an empty tracker with a negotiated capacity.
    pub fn new(max_outstanding: usize) -> Self {
        Self {
            max_outstanding,
            pending: BTreeMap::new(),
        }
    }

    /// Returns the number of requests awaiting responses.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Registers an outgoing confirmed request.
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedError`] for duplicate IDs or exhausted capacity.
    pub fn register(&mut self, invoke_id: u32) -> Result<(), ConfirmedError> {
        self.register_inner(invoke_id, None)
    }

    /// Registers an outgoing request with an absolute, caller-defined deadline.
    ///
    /// The tracker deliberately does not prescribe a clock or time unit. Callers must use the
    /// same monotonic time domain when invoking [`Self::expire`].
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedError`] for duplicate IDs or exhausted capacity.
    pub fn register_with_deadline(
        &mut self,
        invoke_id: u32,
        deadline: u64,
    ) -> Result<(), ConfirmedError> {
        self.register_inner(invoke_id, Some(deadline))
    }

    fn register_inner(
        &mut self,
        invoke_id: u32,
        deadline: Option<u64>,
    ) -> Result<(), ConfirmedError> {
        if self.pending.contains_key(&invoke_id) {
            return Err(ConfirmedError::DuplicateInvokeId(invoke_id));
        }
        if self.pending.len() >= self.max_outstanding {
            return Err(ConfirmedError::OutstandingLimit(self.max_outstanding));
        }
        self.pending.insert(invoke_id, deadline);
        Ok(())
    }

    /// Completes an outstanding request.
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedError`] if the response ID is unknown.
    pub fn complete(&mut self, invoke_id: u32) -> Result<(), ConfirmedError> {
        if self.pending.remove(&invoke_id).is_some() {
            Ok(())
        } else {
            Err(ConfirmedError::UnknownInvokeId(invoke_id))
        }
    }

    pub(crate) fn contains(&self, invoke_id: u32) -> bool {
        self.pending.contains_key(&invoke_id)
    }

    /// Completes a request only if its deadline is later than `now`.
    ///
    /// The request is removed on both success and deadline expiry.
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedError`] for an unknown or expired invocation identifier.
    pub fn complete_at(&mut self, invoke_id: u32, now: u64) -> Result<(), ConfirmedError> {
        match self.pending.remove(&invoke_id) {
            Some(Some(deadline)) if now >= deadline => {
                Err(ConfirmedError::DeadlineElapsed(invoke_id))
            }
            Some(_) => Ok(()),
            None => Err(ConfirmedError::UnknownInvokeId(invoke_id)),
        }
    }

    /// Cancels an outstanding request locally.
    ///
    /// # Errors
    ///
    /// Returns [`ConfirmedError`] if the invocation identifier is unknown.
    pub fn cancel(&mut self, invoke_id: u32) -> Result<(), ConfirmedError> {
        self.complete(invoke_id)
    }

    /// Removes and returns all requests whose deadline is at or before `now`.
    ///
    /// The returned identifiers are sorted to make scheduling and tests deterministic.
    pub fn expire(&mut self, now: u64) -> Vec<u32> {
        let mut expired = self
            .pending
            .iter()
            .filter_map(|(&invoke_id, &deadline)| {
                deadline
                    .filter(|&deadline| deadline <= now)
                    .map(|_| invoke_id)
            })
            .collect::<Vec<_>>();
        expired.sort_unstable();
        for invoke_id in &expired {
            self.pending.remove(invoke_id);
        }
        expired
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn bounded_confirmed_response_preserves_prefix_on_refusal_and_matches_wire_at_limit() {
        use openiec61850_alloc_profile::fail_after;

        let payload = [0x55; 256];
        for invoke_id in [127, 128, u32::MAX] {
            for length in [0, 127, 128, 255, 256] {
                let pdu = ConfirmedPdu {
                    invoke_id,
                    service: ConfirmedService {
                        tag_number: 73,
                        constructed: true,
                        contents: &payload[..length],
                    },
                };
                let mut expected = Vec::new();
                encode_confirmed_response(pdu, &mut expected);
                assert_eq!(
                    fail_after(0, || measure_confirmed_response(pdu)),
                    Ok(expected.len())
                );
                let mut output = b"prefix".to_vec();
                assert_eq!(
                    fail_after(0, || encode_bounded_confirmed_response(
                        pdu,
                        expected.len() - 1,
                        &mut output
                    )),
                    Err(SliceEncodeError::BufferTooSmall {
                        required: expected.len()
                    })
                );
                assert_eq!(output, b"prefix");
                encode_bounded_confirmed_response(pdu, expected.len(), &mut output).unwrap();
                assert_eq!(&output[..6], b"prefix");
                assert_eq!(&output[6..], expected);
                assert_eq!(decode_confirmed_response(&output[6..]), Ok(pdu));
            }
        }
    }

    #[test]
    fn identify_request_matches_expected_wire_vector() {
        let mut encoded = Vec::new();
        encode_identify_request(1, &mut encoded);
        assert_eq!(encoded, [0xa0, 5, 2, 1, 1, 0x82, 0]);
        assert_eq!(decode_identify_request(&encoded), Ok(1));
    }

    #[test]
    fn round_trips_identify_response() {
        let response = IdentifyResponse {
            vendor_name: b"OpenIEC",
            model_name: b"VirtualIED",
            revision: env!("CARGO_PKG_VERSION").as_bytes(),
        };
        let mut encoded = Vec::new();
        encode_identify_response(7, response, &mut encoded).expect("Identify response encode");
        assert_eq!(decode_identify_response(&encoded), Ok((7, response)));
    }

    #[test]
    fn tracks_outstanding_invocations() {
        let mut tracker = ConfirmedTracker::new(1);
        assert_eq!(tracker.register(10), Ok(()));
        assert_eq!(
            tracker.register(11),
            Err(ConfirmedError::OutstandingLimit(1))
        );
        assert_eq!(tracker.complete(10), Ok(()));
        assert_eq!(
            tracker.complete(10),
            Err(ConfirmedError::UnknownInvokeId(10))
        );
    }

    #[test]
    fn cancels_and_expires_invocations_deterministically() {
        let mut tracker = ConfirmedTracker::new(4);
        tracker
            .register_with_deadline(30, 200)
            .expect("register deadline");
        tracker
            .register_with_deadline(10, 100)
            .expect("register deadline");
        tracker.register(20).expect("register without deadline");

        assert_eq!(tracker.expire(99), [] as [u32; 0]);
        assert_eq!(tracker.expire(100), [10]);
        assert_eq!(tracker.cancel(20), Ok(()));
        assert_eq!(tracker.expire(200), [30]);
        assert_eq!(tracker.pending_count(), 0);
    }
}
