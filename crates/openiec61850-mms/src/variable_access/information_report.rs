//! Bounded unsolicited MMS InformationReport codec.
//! ISO 9506-2:2003 Ed.2; IEC 61850-8-1 Ed.2.1; PROVISIONAL.
//! This envelope does not interpret IEC report-control-block payloads.
use super::borrowed::{decode_access_results, encode_access_results};
use super::specifications::{decode_access, encode_access};
#[cfg(feature = "alloc")]
use super::{AccessResult, VariableAccess};
use super::{
    BorrowedAccessResults, BorrowedVariableAccess, Class, Tag, VariableAccessError,
    VariableAccessLimits, decode_tlv,
};
use crate::writer::{Writer, encode_into, measured};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
const UNCONFIRMED: Tag = Tag::new(Class::ContextSpecific, true, 3);
const INFORMATION_REPORT: Tag = Tag::new(Class::ContextSpecific, true, 0);
const REPORT_RESULTS: Tag = Tag::new(Class::ContextSpecific, true, 0);

/// Bounds for one unsolicited report; whole application queues need separate limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InformationReportLimits {
    /// Maximum complete PDU size.
    pub max_pdu_size: usize,
    /// Variable selection, result-count and nested value bounds.
    pub variables: VariableAccessLimits,
}
impl Default for InformationReportLimits {
    fn default() -> Self {
        Self {
            max_pdu_size: 65536,
            variables: VariableAccessLimits::default(),
        }
    }
}
/// Report borrowing caller arrays or fully validated immutable receive storage.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BorrowedInformationReport<'a> {
    /// Explicit variables or named variable list, including AlternateAccess selections.
    pub variables: BorrowedVariableAccess<'a>,
    /// Ordered complete access results.
    pub results: BorrowedAccessResults<'a>,
}

impl core::fmt::Debug for BorrowedInformationReport<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BorrowedInformationReport")
            .field("result_count", &self.results.len())
            .finish_non_exhaustive()
    }
}
/// Report with allocated variable and result containers; leaf bytes remain borrowed.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct InformationReport<'a> {
    /// Explicit variables or named variable list.
    pub variables: VariableAccess<'a>,
    /// Ordered access results.
    pub results: Vec<AccessResult<'a>>,
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for InformationReport<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InformationReport")
            .field("result_count", &self.results.len())
            .finish_non_exhaustive()
    }
}
/// Immutable owned report, safe to retain after subsequent polls.
#[cfg(feature = "alloc")]
#[derive(Clone, Eq, PartialEq)]
pub struct OwnedInformationReport {
    encoded: Vec<u8>,
    limits: InformationReportLimits,
}
#[cfg(feature = "alloc")]
impl core::fmt::Debug for OwnedInformationReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OwnedInformationReport")
            .field("encoded_len", &self.encoded.len())
            .field("encoded", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}
#[cfg(feature = "alloc")]
impl OwnedInformationReport {
    /// Validate bounded wire input and detach it from the receive buffer.
    ///
    /// # Errors
    /// Rejects malformed, oversized, unsupported or count-inconsistent reports.
    pub fn decode(
        input: &[u8],
        limits: InformationReportLimits,
    ) -> Result<Self, VariableAccessError> {
        decode_information_report_borrowed(input, limits)?;
        Ok(Self {
            encoded: input.to_vec(),
            limits,
        })
    }
    /// Borrow the validated report from this immutable owned result.
    ///
    /// # Panics
    /// Only if an internal codec invariant is violated; public APIs cannot mutate these bytes.
    #[must_use]
    pub fn as_borrowed(&self) -> InformationReport<'_> {
        decode_information_report(&self.encoded, self.limits).expect("validated immutable report")
    }
    /// Borrow the validated report without allocating variable/result containers.
    /// # Panics
    /// Only if the internal immutable-codec invariant is violated.
    #[must_use]
    pub fn as_core(&self) -> BorrowedInformationReport<'_> {
        decode_information_report_borrowed(&self.encoded, self.limits)
            .expect("validated immutable report")
    }
    /// Borrow the complete validated PDU without decoding or allocating.
    pub fn encoded(&self) -> &[u8] {
        &self.encoded
    }
    /// Number of retained wire octets, for application queue accounting.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.encoded.len()
    }
}

fn check_size(length: usize, limit: usize) -> Result<(), VariableAccessError> {
    if length > limit {
        Err(VariableAccessError::ResourceLimitExceeded {
            resource: "information-report PDU",
            limit,
        })
    } else {
        Ok(())
    }
}
fn check_result_count(
    variables: BorrowedVariableAccess<'_>,
    count: usize,
) -> Result<(), VariableAccessError> {
    if variables
        .variable_count()
        .is_some_and(|expected| expected != count)
    {
        return Err(VariableAccessError::MissingField(
            "information-report result count",
        ));
    }
    Ok(())
}
fn encode_report(
    report: BorrowedInformationReport<'_>,
    limits: InformationReportLimits,
    writer: &mut Writer<'_>,
) -> Result<(), VariableAccessError> {
    encode_report_results(
        report.variables,
        report.results.len(),
        limits,
        writer,
        |writer| encode_access_results(report.results, limits.variables, writer),
    )
}

pub(crate) fn encode_report_results(
    variables: BorrowedVariableAccess<'_>,
    count: usize,
    limits: InformationReportLimits,
    writer: &mut Writer<'_>,
    results: impl Fn(&mut Writer<'_>) -> Result<(), VariableAccessError>,
) -> Result<(), VariableAccessError> {
    check_result_count(variables, count)?;
    if count > limits.variables.max_items {
        return Err(VariableAccessError::ResourceLimitExceeded {
            resource: "report result count",
            limit: limits.variables.max_items,
        });
    }
    let payload = |writer: &mut Writer<'_>| {
        encode_access(variables, limits.variables, writer)?;
        writer.tlv_with(REPORT_RESULTS, &results)
    };
    let service = |writer: &mut Writer<'_>| writer.tlv_with(INFORMATION_REPORT, payload);
    let envelope = |writer: &mut Writer<'_>| writer.tlv_with(UNCONFIRMED, service);
    check_size(measured(envelope)?, limits.max_pdu_size)?;
    envelope(writer)
}
/// Measure the complete validated unconfirmed report without allocation or output mutation.
/// # Errors
/// The same variable/Data/count/size validation as the caller-output encoder.
pub fn information_report_size(
    report: BorrowedInformationReport<'_>,
    limits: InformationReportLimits,
) -> Result<usize, VariableAccessError> {
    measured(|writer| encode_report(report, limits, writer))
}
/// Encode atomically into caller output; failures preserve all bytes and success preserves tail.
/// # Errors
/// Invalid variables/Data, explicit count mismatch, quotas, capacity or size overflow.
pub fn encode_information_report_into(
    report: BorrowedInformationReport<'_>,
    limits: InformationReportLimits,
    output: &mut [u8],
) -> Result<usize, VariableAccessError> {
    encode_into(output, |writer| encode_report(report, limits, writer))
}
/// Validate the whole unconfirmed envelope, variables and results without allocation.
/// # Errors
/// Malformed envelope/content, trailing extensions, count mismatch or exceeded quotas.
pub fn decode_information_report_borrowed(
    input: &[u8],
    limits: InformationReportLimits,
) -> Result<BorrowedInformationReport<'_>, VariableAccessError> {
    check_size(input.len(), limits.max_pdu_size)?;
    let (pdu, rest) = decode_tlv(input)?;
    if pdu.tag != UNCONFIRMED || !rest.is_empty() {
        return Err(VariableAccessError::MissingField("unconfirmed PDU"));
    }
    let (service, rest) = decode_tlv(pdu.value)?;
    if service.tag != INFORMATION_REPORT || !rest.is_empty() {
        return Err(VariableAccessError::MissingField(
            "information-report service",
        ));
    }
    let (variables, rest) = decode_access(service.value, limits.variables)?;
    let (list, rest) = decode_tlv(rest)?;
    if list.tag != REPORT_RESULTS || !rest.is_empty() {
        return Err(VariableAccessError::MissingField("report access results"));
    }
    let results = decode_access_results(list.value, limits.variables, "report result count")?;
    check_result_count(variables, results.len())?;
    Ok(BorrowedInformationReport { variables, results })
}
/// Append an allocated-container report using the shared caller-memory codec.
/// # Errors
/// Invalid variables/Data, explicit count mismatch, quotas or size overflow.
#[cfg(feature = "alloc")]
pub fn encode_information_report(
    report: &InformationReport<'_>,
    limits: InformationReportLimits,
    output: &mut Vec<u8>,
) -> Result<(), VariableAccessError> {
    let report = BorrowedInformationReport {
        variables: BorrowedVariableAccess::from_owned(&report.variables),
        results: BorrowedAccessResults::from_owned(&report.results),
    };
    crate::writer::append(output, |writer| encode_report(report, limits, writer))
}
/// Decode into allocated containers using the shared validated borrowed representation.
/// # Errors
/// Malformed envelope/content, trailing extensions, count mismatch or exceeded quotas.
#[cfg(feature = "alloc")]
pub fn decode_information_report(
    input: &[u8],
    limits: InformationReportLimits,
) -> Result<InformationReport<'_>, VariableAccessError> {
    let report = decode_information_report_borrowed(input, limits)?;
    Ok(InformationReport {
        variables: report.variables.to_owned(),
        results: report
            .results
            .iter()
            .map(super::BorrowedAccessResult::to_owned)
            .collect(),
    })
}

#[cfg(all(test, feature = "alloc"))]
mod peer_tests {
    use super::*;
    use crate::{BitString, data::Data, variable_access::ObjectName};

    // Captured from pinned libiec61850 1.6.2, 2026-09-15, URCB EventsIndexed01.
    // See docs/STANDARDS_AND_VERIFICATION.md (independent report-close evidence); no upstream source used.
    const REPORT: &[u8] = b"\xa3\x29\xa0\x27\xa1\x05\x80\x03RPT\xa0\x1e\x8a\x07Events2\x84\x03\x06\x00\x00\x84\x02\x04\xf0\x83\x01\x00\x83\x01\x00\x83\x01\x00\x83\x01\x00";

    #[test]
    fn independent_integrity_report_preserves_identity_options_inclusion_and_values() {
        let limits = InformationReportLimits {
            max_pdu_size: REPORT.len(),
            variables: VariableAccessLimits {
                max_items: 7,
                ..VariableAccessLimits::default()
            },
        };
        let report = OwnedInformationReport::decode(REPORT, limits).unwrap();
        let borrowed = report.as_borrowed();
        assert_eq!(
            borrowed.variables,
            VariableAccess::VariableListName(ObjectName::VmdSpecific(b"RPT"))
        );
        assert_eq!(
            borrowed.results,
            [
                AccessResult::Success(Data::VisibleString(b"Events2")),
                AccessResult::Success(Data::BitString(BitString {
                    unused_bits: 6,
                    bytes: &[0, 0]
                })),
                AccessResult::Success(Data::BitString(BitString {
                    unused_bits: 4,
                    bytes: &[0xf0]
                })),
                AccessResult::Success(Data::Boolean(false)),
                AccessResult::Success(Data::Boolean(false)),
                AccessResult::Success(Data::Boolean(false)),
                AccessResult::Success(Data::Boolean(false)),
            ]
        );
        let mut encoded = Vec::new();
        encode_information_report(&borrowed, limits, &mut encoded).unwrap();
        assert_eq!(encoded, REPORT);
        assert_eq!(report.encoded_len(), 43);
        for limited in [
            InformationReportLimits {
                max_pdu_size: 42,
                ..limits
            },
            InformationReportLimits {
                variables: VariableAccessLimits {
                    max_items: 6,
                    ..limits.variables
                },
                ..limits
            },
        ] {
            assert!(OwnedInformationReport::decode(REPORT, limited).is_err());
        }
    }
}
