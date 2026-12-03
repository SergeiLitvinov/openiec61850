//! Bounded structured security events without secret-bearing payload fields.
//!
//! Standard baseline: IEC 62351 series security-monitoring requirements selected in the project
//! threat model. Verification: `PROVISIONAL`.

use std::collections::VecDeque;
use std::error::Error;
use std::fmt;

/// Protocol or boundary that produced an event.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityProtocol {
    /// TCP or runtime transport.
    Transport,
    /// OSI session/presentation/ACSE association.
    Association,
    /// Manufacturing Message Specification.
    Mms,
    /// GOOSE.
    Goose,
    /// Sampled Values.
    SampledValues,
    /// SCL or model input.
    Scl,
    /// TLS channel.
    Tls,
    /// Certificate or key lifecycle.
    Pki,
    /// Persistent storage.
    Storage,
    /// Local application authorization.
    Authorization,
}

/// Stable event severity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecuritySeverity {
    /// Expected lifecycle information.
    Information,
    /// Weakened or suspicious behavior requiring attention.
    Warning,
    /// Rejected or failed security control.
    Incident,
}

/// Stable machine-readable security reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum SecurityEventCode {
    /// Protected session became established.
    SessionEstablished = 1,
    /// Authentication failed.
    AuthenticationFailed = 2,
    /// Authorization denied an operation.
    AuthorizationDenied = 3,
    /// Certificate validation failed.
    CertificateInvalid = 4,
    /// Revocation status was invalid or unavailable under policy.
    RevocationFailed = 5,
    /// A required protected profile could not be negotiated.
    DowngradeRejected = 6,
    /// Malformed external input was rejected.
    MalformedInput = 7,
    /// A configured resource limit rejected work.
    ResourceLimit = 8,
    /// Replay, duplicate, or ordering policy rejected input.
    ReplayRejected = 9,
    /// A credential or trust generation changed.
    KeyGenerationChanged = 10,
    /// Persistent state failed integrity or atomicity validation.
    StorageIntegrityFailed = 11,
    /// An explicit compatibility mode was used.
    CompatibilityMode = 12,
    /// Distinct events were suppressed by the bounded rate policy.
    RateLimitDrop = 13,
    /// Required protected stream terminated; details remain in the typed operation error.
    ProtectedStreamFailed = 14,
}

/// Borrowed non-secret event submitted by an adapter or application.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SecurityEvent<'a> {
    /// Monotonic timestamp in milliseconds.
    pub monotonic_ms: u64,
    /// Optional UTC timestamp in seconds.
    pub utc_s: Option<u64>,
    /// Source protocol or boundary.
    pub protocol: SecurityProtocol,
    /// Event severity.
    pub severity: SecuritySeverity,
    /// Stable reason code.
    pub code: SecurityEventCode,
    /// Optional sanitized peer, stream, or principal identifier.
    pub identity: Option<&'a str>,
    /// Optional sanitized object reference; never a process value or payload.
    pub object_reference: Option<&'a str>,
    /// Optional application association identifier.
    pub association: Option<u64>,
    /// Optional credential/security configuration generation.
    pub generation: Option<u64>,
}

impl fmt::Debug for SecurityEvent<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityEvent")
            .field("monotonic_ms", &self.monotonic_ms)
            .field("utc_s", &self.utc_s)
            .field("protocol", &self.protocol)
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("identity", &self.identity.map(|_| "[REDACTED]"))
            .field(
                "object_reference",
                &self.object_reference.map(|_| "[REDACTED]"),
            )
            .field("association", &self.association)
            .field("generation", &self.generation)
            .finish()
    }
}

/// Owned retained event with deterministic aggregation metadata.
#[derive(Clone, Eq, PartialEq)]
pub struct SecurityEventRecord {
    /// First monotonic occurrence.
    pub first_monotonic_ms: u64,
    /// Most recent monotonic occurrence.
    pub last_monotonic_ms: u64,
    /// UTC time supplied for the most recent occurrence.
    pub utc_s: Option<u64>,
    /// Source protocol or boundary.
    pub protocol: SecurityProtocol,
    /// Event severity.
    pub severity: SecuritySeverity,
    /// Stable reason code.
    pub code: SecurityEventCode,
    /// Sanitized non-secret identity.
    pub identity: Option<String>,
    /// Sanitized object reference.
    pub object_reference: Option<String>,
    /// Application association identifier.
    pub association: Option<u64>,
    /// Credential/security configuration generation.
    pub generation: Option<u64>,
    /// Number of identical occurrences represented by this record.
    pub occurrences: u32,
}

impl fmt::Debug for SecurityEventRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityEventRecord")
            .field("first_monotonic_ms", &self.first_monotonic_ms)
            .field("last_monotonic_ms", &self.last_monotonic_ms)
            .field("utc_s", &self.utc_s)
            .field("protocol", &self.protocol)
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("identity", &self.identity.as_ref().map(|_| "[REDACTED]"))
            .field(
                "object_reference",
                &self.object_reference.as_ref().map(|_| "[REDACTED]"),
            )
            .field("association", &self.association)
            .field("generation", &self.generation)
            .field("occurrences", &self.occurrences)
            .finish()
    }
}

/// Event retention, field, aggregation, and admission bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityEventLimits {
    /// Maximum retained records.
    pub max_records: usize,
    /// Maximum UTF-8 bytes in one identity.
    pub max_identity_octets: usize,
    /// Maximum UTF-8 bytes in one object reference.
    pub max_object_reference_octets: usize,
    /// Identical events within this interval are aggregated.
    pub aggregation_window_ms: u64,
    /// Maximum distinct stored records beginning in one admission window.
    pub max_distinct_events_per_window: usize,
    /// Admission-window duration.
    pub admission_window_ms: u64,
}

impl Default for SecurityEventLimits {
    fn default() -> Self {
        Self {
            max_records: 1024,
            max_identity_octets: 256,
            max_object_reference_octets: 256,
            aggregation_window_ms: 1_000,
            max_distinct_events_per_window: 256,
            admission_window_ms: 1_000,
        }
    }
}

/// Event validation or log construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityEventError {
    /// One or more configured limits are zero.
    InvalidLimits,
    /// Identity exceeds its configured bound.
    IdentityLimit(usize),
    /// Object reference exceeds its configured bound.
    ObjectReferenceLimit(usize),
    /// A text field contains control characters and is not sanitized.
    UnsafeText,
    /// Monotonic event time moved backwards.
    TimestampRegression,
}

impl fmt::Display for SecurityEventError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid security-event limits"),
            Self::IdentityLimit(limit) => write!(formatter, "security identity exceeds {limit}"),
            Self::ObjectReferenceLimit(limit) => {
                write!(formatter, "security object reference exceeds {limit}")
            }
            Self::UnsafeText => formatter.write_str("security event contains unsafe text"),
            Self::TimestampRegression => formatter.write_str("security event time moved backwards"),
        }
    }
}

impl Error for SecurityEventError {}

/// Result of submitting one valid event.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityEventDisposition {
    /// A new record was retained.
    Stored,
    /// An existing identical record was updated.
    Aggregated,
    /// A distinct event was suppressed by the admission bound.
    RateLimited,
}

/// Provider-neutral event destination.
pub trait SecurityEventSink {
    /// Records one already-sanitized event.
    ///
    /// # Errors
    ///
    /// Returns validation or ordering errors without partially changing the destination.
    fn record(
        &mut self,
        event: SecurityEvent<'_>,
    ) -> Result<SecurityEventDisposition, SecurityEventError>;
}

/// Deterministic bounded in-memory event sink suitable for adapters and tests.
#[derive(Clone, Debug)]
pub struct BoundedSecurityEventLog {
    limits: SecurityEventLimits,
    records: VecDeque<SecurityEventRecord>,
    admission_window_start_ms: Option<u64>,
    distinct_in_window: usize,
    rate_limited_events: u64,
    evicted_records: u64,
    last_event_ms: Option<u64>,
}

impl BoundedSecurityEventLog {
    /// Creates an empty bounded log.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityEventError::InvalidLimits`] when a bound is zero.
    pub fn new(limits: SecurityEventLimits) -> Result<Self, SecurityEventError> {
        if limits.max_records == 0
            || limits.max_identity_octets == 0
            || limits.max_object_reference_octets == 0
            || limits.max_distinct_events_per_window == 0
            || limits.admission_window_ms == 0
        {
            return Err(SecurityEventError::InvalidLimits);
        }
        Ok(Self {
            limits,
            records: VecDeque::new(),
            admission_window_start_ms: None,
            distinct_in_window: 0,
            rate_limited_events: 0,
            evicted_records: 0,
            last_event_ms: None,
        })
    }

    /// Returns retained records from oldest to newest.
    pub fn records(&self) -> impl ExactSizeIterator<Item = &SecurityEventRecord> {
        self.records.iter()
    }

    /// Returns the cumulative number of distinct events suppressed by admission policy.
    #[must_use]
    pub const fn rate_limited_events(&self) -> u64 {
        self.rate_limited_events
    }

    /// Returns the cumulative number of records removed by retention policy.
    #[must_use]
    pub const fn evicted_records(&self) -> u64 {
        self.evicted_records
    }
}

impl SecurityEventSink for BoundedSecurityEventLog {
    fn record(
        &mut self,
        event: SecurityEvent<'_>,
    ) -> Result<SecurityEventDisposition, SecurityEventError> {
        validate_event(event, self.limits)?;
        if self
            .last_event_ms
            .is_some_and(|last| event.monotonic_ms < last)
        {
            return Err(SecurityEventError::TimestampRegression);
        }

        if let Some(existing) = self.records.back_mut().filter(|existing| {
            same_event(existing, event)
                && event
                    .monotonic_ms
                    .saturating_sub(existing.last_monotonic_ms)
                    <= self.limits.aggregation_window_ms
        }) {
            existing.last_monotonic_ms = event.monotonic_ms;
            existing.utc_s = event.utc_s;
            existing.occurrences = existing.occurrences.saturating_add(1);
            self.last_event_ms = Some(event.monotonic_ms);
            return Ok(SecurityEventDisposition::Aggregated);
        }

        let window_start = self
            .admission_window_start_ms
            .get_or_insert(event.monotonic_ms);
        if event.monotonic_ms.saturating_sub(*window_start) >= self.limits.admission_window_ms {
            *window_start = event.monotonic_ms;
            self.distinct_in_window = 0;
        }
        if self.distinct_in_window == self.limits.max_distinct_events_per_window {
            self.rate_limited_events = self.rate_limited_events.saturating_add(1);
            self.last_event_ms = Some(event.monotonic_ms);
            return Ok(SecurityEventDisposition::RateLimited);
        }

        let record = SecurityEventRecord {
            first_monotonic_ms: event.monotonic_ms,
            last_monotonic_ms: event.monotonic_ms,
            utc_s: event.utc_s,
            protocol: event.protocol,
            severity: event.severity,
            code: event.code,
            identity: event.identity.map(str::to_owned),
            object_reference: event.object_reference.map(str::to_owned),
            association: event.association,
            generation: event.generation,
            occurrences: 1,
        };
        if self.records.len() == self.limits.max_records {
            self.records.pop_front();
            self.evicted_records = self.evicted_records.saturating_add(1);
        }
        self.records.push_back(record);
        self.distinct_in_window += 1;
        self.last_event_ms = Some(event.monotonic_ms);
        Ok(SecurityEventDisposition::Stored)
    }
}

fn validate_event(
    event: SecurityEvent<'_>,
    limits: SecurityEventLimits,
) -> Result<(), SecurityEventError> {
    if event
        .identity
        .is_some_and(|value| value.len() > limits.max_identity_octets)
    {
        return Err(SecurityEventError::IdentityLimit(
            limits.max_identity_octets,
        ));
    }
    if event
        .object_reference
        .is_some_and(|value| value.len() > limits.max_object_reference_octets)
    {
        return Err(SecurityEventError::ObjectReferenceLimit(
            limits.max_object_reference_octets,
        ));
    }
    if event
        .identity
        .into_iter()
        .chain(event.object_reference)
        .any(|value| value.chars().any(char::is_control))
    {
        return Err(SecurityEventError::UnsafeText);
    }
    Ok(())
}

fn same_event(record: &SecurityEventRecord, event: SecurityEvent<'_>) -> bool {
    record.protocol == event.protocol
        && record.severity == event.severity
        && record.code == event.code
        && record.identity.as_deref() == event.identity
        && record.object_reference.as_deref() == event.object_reference
        && record.association == event.association
        && record.generation == event.generation
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(time: u64, code: SecurityEventCode) -> SecurityEvent<'static> {
        SecurityEvent {
            monotonic_ms: time,
            utc_s: None,
            protocol: SecurityProtocol::Tls,
            severity: SecuritySeverity::Incident,
            code,
            identity: Some("peer-1"),
            object_reference: None,
            association: Some(7),
            generation: Some(3),
        }
    }

    #[test]
    fn aggregates_identical_events_without_spending_distinct_quota() {
        let limits = SecurityEventLimits {
            max_distinct_events_per_window: 1,
            ..SecurityEventLimits::default()
        };
        let mut log = BoundedSecurityEventLog::new(limits).expect("log");
        assert_eq!(
            log.record(event(10, SecurityEventCode::AuthenticationFailed)),
            Ok(SecurityEventDisposition::Stored)
        );
        assert_eq!(
            log.record(event(11, SecurityEventCode::AuthenticationFailed)),
            Ok(SecurityEventDisposition::Aggregated)
        );
        assert_eq!(log.records().next().expect("record").occurrences, 2);
        assert_eq!(
            log.record(event(12, SecurityEventCode::CertificateInvalid)),
            Ok(SecurityEventDisposition::RateLimited)
        );
        assert_eq!(log.rate_limited_events(), 1);
    }

    #[test]
    fn event_debug_redacts_identity_and_topology_in_retained_logs() {
        let mut submitted = event(10, SecurityEventCode::AuthorizationDenied);
        submitted.identity = Some("private-principal");
        submitted.object_reference = Some("private-topology/IED$DO");
        let mut log = BoundedSecurityEventLog::new(SecurityEventLimits::default()).unwrap();
        assert_eq!(log.record(submitted), Ok(SecurityEventDisposition::Stored));
        let retained = log.records().next().unwrap();
        for formatted in [
            format!("{submitted:?}"),
            format!("{submitted:#?}"),
            format!("{retained:?}"),
            format!("{log:#?}"),
        ] {
            assert!(!formatted.contains("private-principal"));
            assert!(!formatted.contains("private-topology"));
            assert_eq!(formatted.matches("[REDACTED]").count(), 2);
            assert!(formatted.contains("AuthorizationDenied"));
        }
        assert_eq!(retained.identity.as_deref(), submitted.identity);
        assert_eq!(
            retained.object_reference.as_deref(),
            submitted.object_reference
        );
    }

    #[test]
    fn rejects_unsanitized_or_regressing_events_atomically() {
        let mut log = BoundedSecurityEventLog::new(SecurityEventLimits::default()).expect("log");
        assert_eq!(
            log.record(event(10, SecurityEventCode::SessionEstablished)),
            Ok(SecurityEventDisposition::Stored)
        );
        let mut unsafe_event = event(11, SecurityEventCode::MalformedInput);
        unsafe_event.identity = Some("peer\nsecret");
        assert_eq!(
            log.record(unsafe_event),
            Err(SecurityEventError::UnsafeText)
        );
        assert_eq!(
            log.record(event(9, SecurityEventCode::MalformedInput)),
            Err(SecurityEventError::TimestampRegression)
        );
        assert_eq!(log.records().len(), 1);
    }

    #[test]
    fn retention_is_bounded_and_observable() {
        let limits = SecurityEventLimits {
            max_records: 1,
            max_distinct_events_per_window: 2,
            ..SecurityEventLimits::default()
        };
        let mut log = BoundedSecurityEventLog::new(limits).expect("log");
        assert_eq!(
            log.record(event(1, SecurityEventCode::AuthenticationFailed)),
            Ok(SecurityEventDisposition::Stored)
        );
        assert_eq!(
            log.record(event(2, SecurityEventCode::CertificateInvalid)),
            Ok(SecurityEventDisposition::Stored)
        );
        assert_eq!(log.records().len(), 1);
        assert_eq!(log.evicted_records(), 1);
    }
}
