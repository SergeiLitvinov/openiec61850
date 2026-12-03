//! Bounded runtime-independent IEC 61850 log storage.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_mms::data::{DataError, DataLimits, decode_data_with_limits};

#[cfg(feature = "std")]
mod checkpoint;

/// Log resource limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogLimits {
    /// Maximum retained entries.
    pub max_entries: usize,
    /// Maximum encoded MMS Data bytes in one entry.
    pub max_entry_octets: usize,
    /// Maximum encoded MMS Data bytes across retained entries.
    pub max_total_octets: usize,
    /// Maximum entries returned by one query.
    pub max_query_entries: usize,
}

impl Default for LogLimits {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_entry_octets: 1024 * 1024,
            max_total_octets: 16 * 1024 * 1024,
            max_query_entries: 1024,
        }
    }
}

/// Immutable retained log entry.
#[derive(Clone, Eq, PartialEq)]
pub struct LogEntry {
    /// Monotonic identifier assigned by the store.
    pub entry_id: u64,
    /// Timestamp in the caller-defined UTC time domain.
    pub timestamp: u64,
    /// Application/mapping-defined reason bits.
    pub reason: u16,
    /// Complete encoded MMS Data value.
    pub encoded_data: Vec<u8>,
}

impl fmt::Debug for LogEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogEntry")
            .field("entry_id", &self.entry_id)
            .field("reason", &self.reason)
            .field("encoded_size", &self.encoded_data.len())
            .finish_non_exhaustive()
    }
}

/// Log construction, append, or query failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LogError {
    /// One or more configured limits are zero or inconsistent.
    InvalidLimits,
    /// An entry is larger than a configured resource bound.
    EntryLimit(usize),
    /// Query limit exceeds the configured bound.
    QueryLimit(usize),
    /// Timestamps must not move backwards.
    TimestampRegression,
    /// Entry identifier space was exhausted.
    IdentifierOverflow,
    /// Encoded value is not one complete bounded MMS Data value.
    Data(DataError),
}

impl fmt::Display for LogError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid log limits"),
            Self::EntryLimit(limit) => write!(formatter, "log entry exceeds limit {limit}"),
            Self::QueryLimit(limit) => write!(formatter, "log query exceeds limit {limit}"),
            Self::TimestampRegression => formatter.write_str("log timestamp moved backwards"),
            Self::IdentifierOverflow => formatter.write_str("log entry identifier overflow"),
            Self::Data(error) => error.fmt(formatter),
        }
    }
}

impl Error for LogError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}

/// Deterministic in-memory log with bounded eviction.
#[derive(Clone)]
pub struct LogStore {
    limits: LogLimits,
    entries: VecDeque<LogEntry>,
    total_octets: usize,
    next_entry_id: u64,
    overflowed: bool,
}

impl fmt::Debug for LogStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogStore")
            .field("limits", &self.limits)
            .field("count", &self.entries.len())
            .field("total_octets", &self.total_octets)
            .field("overflowed", &self.overflowed)
            .finish_non_exhaustive()
    }
}

impl LogStore {
    /// Return the configured retention/query bounds without exposing history or counters.
    #[must_use]
    pub const fn limits(&self) -> LogLimits {
        self.limits
    }
    /// Creates an empty log.
    ///
    /// # Errors
    ///
    /// Returns [`LogError::InvalidLimits`] for zero or inconsistent limits.
    pub fn new(limits: LogLimits) -> Result<Self, LogError> {
        if limits.max_entries == 0
            || limits.max_entry_octets == 0
            || limits.max_total_octets < limits.max_entry_octets
            || limits.max_query_entries == 0
        {
            return Err(LogError::InvalidLimits);
        }
        Ok(Self {
            limits,
            entries: VecDeque::new(),
            total_octets: 0,
            next_entry_id: 1,
            overflowed: false,
        })
    }

    /// Appends a validated entry and returns its identifier.
    ///
    /// Oldest entries are evicted deterministically when a retention bound is reached.
    ///
    /// # Errors
    ///
    /// Returns [`LogError`] for invalid data, size, timestamp, or identifier exhaustion.
    pub fn append(
        &mut self,
        timestamp: u64,
        reason: u16,
        encoded_data: &[u8],
    ) -> Result<u64, LogError> {
        if encoded_data.len() > self.limits.max_entry_octets {
            return Err(LogError::EntryLimit(self.limits.max_entry_octets));
        }
        if self
            .entries
            .back()
            .is_some_and(|entry| timestamp < entry.timestamp)
        {
            return Err(LogError::TimestampRegression);
        }
        decode_data_with_limits(
            encoded_data,
            DataLimits {
                max_encoded_size: self.limits.max_entry_octets,
                max_value_octets: self.limits.max_entry_octets,
                ..DataLimits::default()
            },
        )
        .map_err(LogError::Data)?;
        let entry_id = self.next_entry_id;
        let next_entry_id = entry_id
            .checked_add(1)
            .ok_or(LogError::IdentifierOverflow)?;
        while self.entries.len() == self.limits.max_entries
            || self
                .total_octets
                .checked_add(encoded_data.len())
                .is_none_or(|total| total > self.limits.max_total_octets)
        {
            let removed = self.entries.pop_front().ok_or(LogError::InvalidLimits)?;
            self.total_octets -= removed.encoded_data.len();
            self.overflowed = true;
        }
        self.next_entry_id = next_entry_id;
        self.total_octets += encoded_data.len();
        self.entries.push_back(LogEntry {
            entry_id,
            timestamp,
            reason,
            encoded_data: encoded_data.to_vec(),
        });
        Ok(entry_id)
    }

    /// Returns entries after `after_id` within the inclusive time interval.
    ///
    /// # Errors
    ///
    /// Returns [`LogError::QueryLimit`] when `limit` is zero or too large.
    pub fn query(
        &self,
        after_id: u64,
        start_time: u64,
        end_time: u64,
        limit: usize,
    ) -> Result<Vec<&LogEntry>, LogError> {
        if limit == 0 || limit > self.limits.max_query_entries {
            return Err(LogError::QueryLimit(self.limits.max_query_entries));
        }
        if start_time > end_time {
            return Ok(Vec::new());
        }
        Ok(self
            .entries
            .iter()
            .filter(|entry| {
                entry.entry_id > after_id
                    && entry.timestamp >= start_time
                    && entry.timestamp <= end_time
            })
            .take(limit)
            .collect())
    }

    /// Borrow the bounded retained journal in chronological order; reverse iteration is supported.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = &LogEntry> + ExactSizeIterator {
        self.entries.iter()
    }

    pub(crate) fn retained_interval(&self) -> (u64, u64) {
        let first = self
            .entries
            .front()
            .map_or(self.next_entry_id, |entry| entry.entry_id);
        (first, self.next_entry_id)
    }

    pub(crate) fn entry_by_id(&self, id: u64) -> Option<&LogEntry> {
        let offset = usize::try_from(id.checked_sub(self.retained_interval().0)?).ok()?;
        self.entries
            .get(offset)
            .filter(|entry| entry.entry_id == id)
    }

    /// Returns whether retention eviction has occurred.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Clears and returns the sticky overflow indication.
    pub fn take_overflow(&mut self) -> bool {
        core::mem::take(&mut self.overflowed)
    }
}

#[cfg(test)]
mod tests {
    use openiec61850_mms::data::{Data, encode_data};

    use super::*;

    fn encoded(value: i64) -> Vec<u8> {
        let mut output = Vec::new();
        encode_data(&Data::Integer(value), &mut output).expect("encode");
        output
    }

    #[test]
    fn evicts_oldest_and_queries_bounded_interval() {
        let mut log = LogStore::new(LogLimits {
            max_entries: 2,
            max_query_entries: 2,
            ..LogLimits::default()
        })
        .expect("log");
        log.append(10, 1, &encoded(1)).expect("first");
        let second = log.append(20, 2, &encoded(2)).expect("second");
        log.append(30, 3, &encoded(3)).expect("third");
        assert!(log.overflowed());
        let entries = log.query(second - 1, 15, 30, 2).expect("query");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].entry_id, second);
        assert_eq!(entries[0].encoded_data, encoded(2));
        let debug = std::format!("{log:?} {:?}", entries[0]);
        assert!(debug.contains("count: 2"));
        assert!(debug.contains("encoded_size: 3"));
        assert!(!debug.contains("encoded_data:"));
        assert!(!debug.contains("entries: ["));
        assert!(log.take_overflow());
        assert!(!log.overflowed());
    }

    #[test]
    fn invalid_append_is_atomic() {
        let mut log = LogStore::new(LogLimits::default()).expect("log");
        log.append(10, 0, &encoded(1)).expect("valid");
        assert!(matches!(
            log.append(9, 0, &[0xff]),
            Err(LogError::TimestampRegression)
        ));
        assert_eq!(log.query(0, 0, u64::MAX, 10).expect("query").len(), 1);
    }
}
