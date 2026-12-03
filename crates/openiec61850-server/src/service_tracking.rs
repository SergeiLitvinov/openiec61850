//! Bounded ACSI service tracking history.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::borrow::ToOwned;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use crate::report_control::AssociationId;

/// Transport-independent tracked ACSI service family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrackedService {
    /// Data read.
    Read,
    /// Data write.
    Write,
    /// Data-set management.
    DataSet,
    /// Report-control operation.
    Report,
    /// Logging operation or query.
    Log,
    /// Control operation.
    Control,
    /// Setting-group operation.
    SettingGroup,
    /// File service.
    File,
    /// Association management.
    Association,
}

/// Mapping-independent service result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceResult {
    /// Service completed successfully.
    Success,
    /// Service failed; codes are interpreted by the MMS/ACSI mapping layer.
    Failure {
        /// Error class code.
        error_class: u8,
        /// Error/additional-cause code.
        error_code: u16,
    },
}

/// One immutable service-tracking record.
#[derive(Clone, Eq, PartialEq)]
pub struct ServiceRecord {
    /// Monotonic tracking sequence.
    pub sequence: u64,
    /// Caller-provided UTC timestamp.
    pub timestamp: u64,
    /// Association that initiated the service.
    pub association: AssociationId,
    /// Service family.
    pub service: TrackedService,
    /// Referenced ACSI object.
    pub object_reference: String,
    /// Final service result.
    pub result: ServiceResult,
}

impl fmt::Debug for ServiceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceRecord")
            .field("sequence", &self.sequence)
            .field("timestamp", &self.timestamp)
            .field("association", &self.association)
            .field("service", &self.service)
            .field("object_reference", &"[REDACTED]")
            .field("result", &self.result)
            .finish()
    }
}

/// Service-tracking resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceTrackingLimits {
    /// Maximum retained records.
    pub max_records: usize,
    /// Maximum UTF-8 bytes in one object reference.
    pub max_object_reference_octets: usize,
    /// Maximum records returned by one query.
    pub max_query_records: usize,
}

impl Default for ServiceTrackingLimits {
    fn default() -> Self {
        Self {
            max_records: 4096,
            max_object_reference_octets: 256,
            max_query_records: 1024,
        }
    }
}

/// Service-tracking construction or insertion failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceTrackingError {
    /// Configured limits are invalid.
    InvalidLimits,
    /// Object reference exceeds its configured byte bound.
    ObjectReferenceLimit(usize),
    /// Timestamps must not move backwards.
    TimestampRegression,
    /// Sequence number space was exhausted.
    SequenceOverflow,
    /// Query limit is zero or too large.
    QueryLimit(usize),
}

impl fmt::Display for ServiceTrackingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid service-tracking limits"),
            Self::ObjectReferenceLimit(limit) => {
                write!(formatter, "service object reference exceeds limit {limit}")
            }
            Self::TimestampRegression => {
                formatter.write_str("service-tracking timestamp moved backwards")
            }
            Self::SequenceOverflow => formatter.write_str("service-tracking sequence overflow"),
            Self::QueryLimit(limit) => write!(formatter, "service query exceeds limit {limit}"),
        }
    }
}

impl Error for ServiceTrackingError {}

/// Deterministic bounded tracking registry.
#[derive(Clone, Debug)]
pub struct ServiceTracker {
    limits: ServiceTrackingLimits,
    records: VecDeque<ServiceRecord>,
    next_sequence: u64,
    dropped_records: u64,
}

impl ServiceTracker {
    /// Configured bounds, without records, sequences or drop counters.
    #[must_use]
    pub const fn limits(&self) -> ServiceTrackingLimits {
        self.limits
    }
    /// Creates an empty tracker.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceTrackingError::InvalidLimits`] for zero limits.
    pub fn new(limits: ServiceTrackingLimits) -> Result<Self, ServiceTrackingError> {
        if limits.max_records == 0
            || limits.max_object_reference_octets == 0
            || limits.max_query_records == 0
        {
            return Err(ServiceTrackingError::InvalidLimits);
        }
        Ok(Self {
            limits,
            records: VecDeque::new(),
            next_sequence: 1,
            dropped_records: 0,
        })
    }

    /// Records a completed service and returns its sequence number.
    ///
    /// # Errors
    ///
    /// Returns a reference, timestamp, or sequence error without changing history.
    pub fn record(
        &mut self,
        timestamp: u64,
        association: AssociationId,
        service: TrackedService,
        object_reference: &str,
        result: ServiceResult,
    ) -> Result<u64, ServiceTrackingError> {
        if object_reference.len() > self.limits.max_object_reference_octets {
            return Err(ServiceTrackingError::ObjectReferenceLimit(
                self.limits.max_object_reference_octets,
            ));
        }
        if self
            .records
            .back()
            .is_some_and(|record| timestamp < record.timestamp)
        {
            return Err(ServiceTrackingError::TimestampRegression);
        }
        let sequence = self.next_sequence;
        let next = sequence
            .checked_add(1)
            .ok_or(ServiceTrackingError::SequenceOverflow)?;
        if self.records.len() == self.limits.max_records {
            self.records.pop_front();
            self.dropped_records = self.dropped_records.saturating_add(1);
        }
        self.records.push_back(ServiceRecord {
            sequence,
            timestamp,
            association,
            service,
            object_reference: object_reference.to_owned(),
            result,
        });
        self.next_sequence = next;
        Ok(sequence)
    }

    /// Returns retained records after `sequence`, optionally restricted to an association.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceTrackingError::QueryLimit`] for a zero or excessive limit.
    pub fn query(
        &self,
        after_sequence: u64,
        association: Option<AssociationId>,
        limit: usize,
    ) -> Result<Vec<&ServiceRecord>, ServiceTrackingError> {
        if limit == 0 || limit > self.limits.max_query_records {
            return Err(ServiceTrackingError::QueryLimit(
                self.limits.max_query_records,
            ));
        }
        Ok(self
            .records
            .iter()
            .filter(|record| {
                record.sequence > after_sequence
                    && association.is_none_or(|value| value == record.association)
            })
            .take(limit)
            .collect())
    }

    /// Returns the newest retained record.
    #[must_use]
    pub fn latest(&self) -> Option<&ServiceRecord> {
        self.records.back()
    }

    /// Returns the cumulative number of retention evictions.
    #[must_use]
    pub const fn dropped_records(&self) -> u64 {
        self.dropped_records
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retains_bounded_history_and_filters_association() {
        let mut tracker = ServiceTracker::new(ServiceTrackingLimits {
            max_records: 2,
            max_query_records: 2,
            ..ServiceTrackingLimits::default()
        })
        .expect("tracker");
        tracker
            .record(
                1,
                AssociationId(1),
                TrackedService::Read,
                "LD0/LLN0.Mod",
                ServiceResult::Success,
            )
            .expect("first");
        tracker
            .record(
                2,
                AssociationId(2),
                TrackedService::Write,
                "LD0/CSWI1.Pos",
                ServiceResult::Failure {
                    error_class: 1,
                    error_code: 2,
                },
            )
            .expect("second");
        tracker
            .record(
                3,
                AssociationId(1),
                TrackedService::Control,
                "LD0/CSWI1.Pos",
                ServiceResult::Success,
            )
            .expect("third");
        assert_eq!(tracker.dropped_records(), 1);
        let records = tracker.query(0, Some(AssociationId(1)), 2).expect("query");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].service, TrackedService::Control);
        assert_eq!(records[0].object_reference, "LD0/CSWI1.Pos");
        for text in [
            alloc::format!("{:?}", records[0]),
            alloc::format!("{tracker:#?}"),
        ] {
            assert!(!text.contains("LD0/"));
            assert!(text.contains("[REDACTED]"));
            assert!(text.contains("Control"));
        }
    }

    #[test]
    fn invalid_record_is_atomic() {
        let mut tracker = ServiceTracker::new(ServiceTrackingLimits {
            max_object_reference_octets: 3,
            ..ServiceTrackingLimits::default()
        })
        .expect("tracker");
        assert_eq!(
            tracker.record(
                1,
                AssociationId(1),
                TrackedService::Read,
                "toolong",
                ServiceResult::Success,
            ),
            Err(ServiceTrackingError::ObjectReferenceLimit(3))
        );
        assert!(tracker.latest().is_none());
    }
}
