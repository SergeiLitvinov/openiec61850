//! Allocation-free Sampled Values publisher and subscriber state machines.
//!
//! Standard baseline: IEC 61850-9-2:2011+A1:2020 CSV, Edition 2.1.
//! Verification: `PROVISIONAL`.

use core::convert::Infallible;
use core::error::Error;
use core::fmt;

/// Sample-clock synchronization state carried by an SV ASDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleSynchronization {
    /// Sample clock is not synchronized.
    None,
    /// Sample clock is synchronized to a local-area clock.
    Local,
    /// Sample clock is synchronized to a global clock.
    Global,
    /// Locally synchronized with an identified clock (wire codes 5 through 254).
    IdentifiedLocal(LocalClockId),
}

/// Identifier from the local-clock range of the pinned SV publisher profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalClockId(u8);

impl SampleSynchronization {
    /// Decode a wire octet. The reserved codes 3, 4 and 255 have no mapping.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::None),
            1 => Some(Self::Local),
            2 => Some(Self::Global),
            5..=254 => Some(Self::IdentifiedLocal(LocalClockId(code))),
            _ => None,
        }
    }

    /// Original smpSynch octet, including the identity of a local clock.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Local => 1,
            Self::Global => 2,
            Self::IdentifiedLocal(id) => id.0,
        }
    }

    /// Clock class used by minimum-synchronization policies (0, 1 or 2).
    #[must_use]
    pub const fn level(self) -> u8 {
        match self {
            Self::IdentifiedLocal(_) => 1,
            other => other.code(),
        }
    }
}

/// Application callback that writes one raw data-set sample into caller-owned storage.
pub trait SampleSource {
    /// Application-defined acquisition error.
    type Error;

    /// Writes a sample and returns the initialized prefix length.
    ///
    /// # Errors
    ///
    /// Returns an acquisition error without advancing publisher protocol state.
    fn sample(
        &mut self,
        sample_count: u16,
        scheduled_time_ns: u64,
        output: &mut [u8],
    ) -> Result<usize, Self::Error>;
}

impl<F, E> SampleSource for F
where
    F: FnMut(u16, u64, &mut [u8]) -> Result<usize, E>,
{
    type Error = E;

    fn sample(
        &mut self,
        sample_count: u16,
        scheduled_time_ns: u64,
        output: &mut [u8],
    ) -> Result<usize, Self::Error> {
        self(sample_count, scheduled_time_ns, output)
    }
}

/// Publisher timing, counter, and resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampledValuesPublisherConfig {
    /// SCL configuration revision.
    pub configuration_revision: u32,
    /// Nanoseconds between samples.
    pub sample_period_ns: u64,
    /// Exclusive `smpCnt` modulus in the range 3..=65536.
    pub sample_count_wrap: u32,
    /// Maximum raw sample bytes.
    pub max_sample_octets: usize,
    /// Advertised clock synchronization state.
    pub synchronization: SampleSynchronization,
}

impl Default for SampledValuesPublisherConfig {
    fn default() -> Self {
        Self {
            configuration_revision: 1,
            sample_period_ns: 250_000,
            sample_count_wrap: 4_000,
            max_sample_octets: 1400,
            synchronization: SampleSynchronization::None,
        }
    }
}

/// One publication borrowing raw sample bytes from the caller's buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampledValuesPublication<'a> {
    /// Current `smpCnt`.
    pub sample_count: u16,
    /// SCL configuration revision.
    pub configuration_revision: u32,
    /// Exact scheduled sample instant in nanoseconds.
    pub reference_time_ns: u64,
    /// Clock synchronization state.
    pub synchronization: SampleSynchronization,
    /// Raw data-set sample bytes.
    pub sample: &'a [u8],
}

/// Publisher scheduling, resource, or acquisition failure.
#[derive(Eq, PartialEq)]
pub enum SampledValuesPublisherError<E = Infallible> {
    /// Timing, counter, or resource policy is invalid.
    InvalidConfiguration,
    /// Caller-provided monotonic time moved backwards.
    TimeRegression,
    /// Next deadline arithmetic overflowed.
    TimeOverflow,
    /// Sample source reported more bytes than the caller buffer or configured maximum.
    SampleLimit(usize),
    /// Application sample acquisition failed.
    Application(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for SampledValuesPublisherError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidConfiguration => f.write_str("InvalidConfiguration"),
            Self::TimeRegression => f.write_str("TimeRegression"),
            Self::TimeOverflow => f.write_str("TimeOverflow"),
            Self::SampleLimit(value_0) => f.debug_tuple("SampleLimit").field(value_0).finish(),
            Self::Application(_) => f.debug_tuple("Application").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: fmt::Display> fmt::Display for SampledValuesPublisherError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid SV publisher configuration"),
            Self::TimeRegression => formatter.write_str("SV monotonic time moved backwards"),
            Self::TimeOverflow => formatter.write_str("SV sampling deadline overflow"),
            Self::SampleLimit(limit) => write!(formatter, "SV sample exceeds limit {limit}"),
            Self::Application(_) => formatter.write_str("SV sample acquisition failed"),
        }
    }
}

impl<E: Error + 'static> Error for SampledValuesPublisherError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Application(error) => Some(error),
            _ => None,
        }
    }
}

/// Periodic allocation-free Sampled Values publisher.
#[derive(Clone, Debug)]
pub struct SampledValuesPublisher {
    config: SampledValuesPublisherConfig,
    sample_count: u16,
    next_due_ns: u64,
    last_now_ns: u64,
    rate_hz: u32,
    fractional_phase: u64,
}

impl SampledValuesPublisher {
    /// Creates a publisher whose first sample is due at `start_time_ns`.
    ///
    /// # Errors
    ///
    /// Returns [`SampledValuesPublisherError::InvalidConfiguration`] for invalid policy.
    pub fn new(
        config: SampledValuesPublisherConfig,
        start_time_ns: u64,
    ) -> Result<Self, SampledValuesPublisherError> {
        if config.sample_period_ns == 0
            || !(3..=65_536).contains(&config.sample_count_wrap)
            || config.max_sample_octets == 0
        {
            return Err(SampledValuesPublisherError::InvalidConfiguration);
        }
        Ok(Self {
            config,
            sample_count: 0,
            next_due_ns: start_time_ns,
            last_now_ns: start_time_ns,
            rate_hz: 0,
            fractional_phase: 0,
        })
    }

    /// Schedule samples at an exact integer rate in Hz, overriding `config.sample_period_ns`.
    /// Deadlines are rounded down to nanoseconds relative to the start, without cumulative drift.
    /// # Errors
    /// The rate must be 1..=1,000,000,000 and the remaining policy must be valid.
    pub fn with_sample_rate_hz(
        mut config: SampledValuesPublisherConfig,
        start_time_ns: u64,
        rate_hz: u32,
    ) -> Result<Self, SampledValuesPublisherError> {
        if !(1..=1_000_000_000).contains(&rate_hz) {
            return Err(SampledValuesPublisherError::InvalidConfiguration);
        }
        config.sample_period_ns = 1_000_000_000 / u64::from(rate_hz);
        let mut publisher = Self::new(config, start_time_ns)?;
        publisher.rate_hz = rate_hz;
        Ok(publisher)
    }

    /// Return the deadline of a future sample relative to the next pending sample.
    #[must_use]
    pub fn deadline_after(&self, samples: u32) -> Option<u64> {
        let (extra_ns, _) = self.fractional_advance(samples);
        self.config
            .sample_period_ns
            .checked_mul(u64::from(samples))?
            .checked_add(extra_ns)?
            .checked_add(self.next_due_ns)
    }

    fn fractional_advance(&self, samples: u32) -> (u64, u64) {
        if self.rate_hz == 0 {
            return (0, 0);
        }
        let rate = u64::from(self.rate_hz);
        let fraction = self.fractional_phase + (1_000_000_000 % rate) * u64::from(samples);
        (fraction / rate, fraction % rate)
    }

    /// Acquires and returns one due sample without allocating.
    ///
    /// Deadlines advance from the scheduled instant rather than `now_ns`, preventing clock drift.
    /// A late caller can repeatedly poll to catch up.
    ///
    /// # Errors
    ///
    /// Returns time, size, or application errors without advancing publisher protocol state.
    pub fn poll<'buffer, S>(
        &mut self,
        now_ns: u64,
        output: &'buffer mut [u8],
        source: &mut S,
    ) -> Result<Option<SampledValuesPublication<'buffer>>, SampledValuesPublisherError<S::Error>>
    where
        S: SampleSource,
    {
        Ok(self.prepare(now_ns, output, source)?.commit())
    }

    /// Acquire one candidate sample without advancing the original scheduler.
    /// Keep this borrowed result across send refusal and commit only after host acceptance.
    /// Drop/discard preserves counters/deadlines, but cannot undo source callback effects
    /// or writes to the caller buffer. Retrying a discarded poll reacquires the sample.
    /// No allocation or transport I/O occurs; clock/acquisition policy remains explicit.
    /// # Errors
    /// Same time/resource/acquisition failures as poll, without scheduler advancement.
    pub fn prepare<'publisher, 'buffer, S: SampleSource>(
        &'publisher mut self,
        now_ns: u64,
        output: &'buffer mut [u8],
        source: &mut S,
    ) -> Result<
        crate::PreparedPublisherPoll<'publisher, Self, SampledValuesPublication<'buffer>>,
        SampledValuesPublisherError<S::Error>,
    > {
        let mut candidate = self.clone();
        let transmission = candidate.poll_advance(now_ns, output, source)?;
        Ok(crate::PreparedPublisherPoll::new(
            self,
            candidate,
            transmission,
        ))
    }

    fn poll_advance<'buffer, S: SampleSource>(
        &mut self,
        now_ns: u64,
        output: &'buffer mut [u8],
        source: &mut S,
    ) -> Result<Option<SampledValuesPublication<'buffer>>, SampledValuesPublisherError<S::Error>>
    {
        if now_ns < self.last_now_ns {
            return Err(SampledValuesPublisherError::TimeRegression);
        }
        if now_ns < self.next_due_ns {
            self.last_now_ns = now_ns;
            return Ok(None);
        }
        let (extra_ns, next_phase) = self.fractional_advance(1);
        let next_due_ns = self
            .next_due_ns
            .checked_add(self.config.sample_period_ns)
            .and_then(|deadline| deadline.checked_add(extra_ns))
            .ok_or(SampledValuesPublisherError::TimeOverflow)?;
        let next_count = (u32::from(self.sample_count) + 1) % self.config.sample_count_wrap;
        let next_count = u16::try_from(next_count)
            .map_err(|_| SampledValuesPublisherError::InvalidConfiguration)?;
        let length = source
            .sample(self.sample_count, self.next_due_ns, output)
            .map_err(SampledValuesPublisherError::Application)?;
        let limit = output.len().min(self.config.max_sample_octets);
        if length > limit {
            return Err(SampledValuesPublisherError::SampleLimit(limit));
        }
        let publication = SampledValuesPublication {
            sample_count: self.sample_count,
            configuration_revision: self.config.configuration_revision,
            reference_time_ns: self.next_due_ns,
            synchronization: self.config.synchronization,
            sample: &output[..length],
        };
        self.sample_count = next_count;
        self.next_due_ns = next_due_ns;
        self.fractional_phase = next_phase;
        self.last_now_ns = now_ns;
        Ok(Some(publication))
    }

    /// Returns the next absolute sample deadline.
    #[must_use]
    pub const fn next_due_ns(&self) -> u64 {
        self.next_due_ns
    }

    /// Returns the next `smpCnt` to publish.
    #[must_use]
    pub const fn sample_count(&self) -> u16 {
        self.sample_count
    }
}

impl fmt::Debug for SampledValuesMessage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SampledValuesMessage")
            .field("sample_count", &self.sample_count)
            .field("configuration_revision", &self.configuration_revision)
            .field("synchronization", &self.synchronization)
            .field("sample_len", &self.sample.len())
            .finish_non_exhaustive()
    }
}

/// Borrowed decoded SV ASDU metadata and raw sample.
/// Debug output summarizes packet metadata and omits sensitive fields.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SampledValuesMessage<'a> {
    /// `smpCnt`.
    pub sample_count: u16,
    /// SCL configuration revision.
    pub configuration_revision: u32,
    /// Optional decoded reference time in nanoseconds.
    pub reference_time_ns: Option<u64>,
    /// Clock synchronization state.
    pub synchronization: SampleSynchronization,
    /// Raw data-set sample bytes.
    pub sample: &'a [u8],
}

/// Subscriber counter and resource policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampledValuesSubscriberConfig {
    /// Required SCL configuration revision.
    pub configuration_revision: u32,
    /// Exclusive `smpCnt` modulus in the range 3..=65536.
    pub sample_count_wrap: u32,
    /// Maximum accepted raw sample bytes.
    pub max_sample_octets: usize,
    /// Whether unsynchronized samples are accepted.
    pub accept_unsynchronized: bool,
}

impl Default for SampledValuesSubscriberConfig {
    fn default() -> Self {
        Self {
            configuration_revision: 1,
            sample_count_wrap: 4_000,
            max_sample_octets: 1400,
            accept_unsynchronized: true,
        }
    }
}

/// Accepted SV sequence classification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampledValuesObservation {
    /// First accepted ASDU.
    Initial,
    /// Expected next sample.
    Next,
    /// Expected next sample crossed the configured counter modulus.
    Rollover,
    /// One or more forward samples were missed.
    Gap {
        /// Number of missing samples.
        missing: u32,
    },
    /// Exact counter duplicate.
    Duplicate,
    /// Older/replayed sample.
    OutOfOrder,
}

/// SV subscriber policy rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampledValuesRejection {
    /// Configuration revision mismatch.
    ConfigurationRevision,
    /// Counter lies outside the configured modulus.
    SampleCount,
    /// Raw sample exceeds the configured bound.
    SampleLimit,
    /// Unsynchronized sample is disallowed.
    Unsynchronized,
}

/// Subscriber construction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampledValuesSubscriberError {
    /// Counter modulus or sample resource bound is invalid.
    InvalidConfiguration,
}

impl fmt::Display for SampledValuesSubscriberError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid SV subscriber configuration")
    }
}

impl Error for SampledValuesSubscriberError {}

/// Accepted classification or policy rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampledValuesReceiveOutcome {
    /// Message was accepted and classified.
    Accepted(SampledValuesObservation),
    /// Message failed policy without changing subscriber state.
    Rejected(SampledValuesRejection),
}

/// Allocation-free SV counter and loss tracker.
#[derive(Clone, Debug)]
pub struct SampledValuesSubscriber {
    config: SampledValuesSubscriberConfig,
    last_sample_count: Option<u16>,
    accepted_samples: u64,
    missing_samples: u64,
}

impl SampledValuesSubscriber {
    /// Creates an empty subscriber.
    ///
    /// # Errors
    ///
    /// Returns [`SampledValuesSubscriberError::InvalidConfiguration`] for invalid policy.
    pub fn new(
        config: SampledValuesSubscriberConfig,
    ) -> Result<Self, SampledValuesSubscriberError> {
        if !(3..=65_536).contains(&config.sample_count_wrap) || config.max_sample_octets == 0 {
            return Err(SampledValuesSubscriberError::InvalidConfiguration);
        }
        Ok(Self {
            config,
            last_sample_count: None,
            accepted_samples: 0,
            missing_samples: 0,
        })
    }

    /// Validates and classifies one borrowed sample without allocation.
    pub fn receive(&mut self, message: SampledValuesMessage<'_>) -> SampledValuesReceiveOutcome {
        if message.configuration_revision != self.config.configuration_revision {
            return SampledValuesReceiveOutcome::Rejected(
                SampledValuesRejection::ConfigurationRevision,
            );
        }
        if u32::from(message.sample_count) >= self.config.sample_count_wrap {
            return SampledValuesReceiveOutcome::Rejected(SampledValuesRejection::SampleCount);
        }
        if message.sample.len() > self.config.max_sample_octets {
            return SampledValuesReceiveOutcome::Rejected(SampledValuesRejection::SampleLimit);
        }
        if message.synchronization == SampleSynchronization::None
            && !self.config.accept_unsynchronized
        {
            return SampledValuesReceiveOutcome::Rejected(SampledValuesRejection::Unsynchronized);
        }
        let observation = self.classify(message.sample_count);
        if !matches!(
            observation,
            SampledValuesObservation::Duplicate | SampledValuesObservation::OutOfOrder
        ) {
            self.last_sample_count = Some(message.sample_count);
            self.accepted_samples = self.accepted_samples.saturating_add(1);
            if let SampledValuesObservation::Gap { missing } = observation {
                self.missing_samples = self.missing_samples.saturating_add(u64::from(missing));
            }
        }
        SampledValuesReceiveOutcome::Accepted(observation)
    }

    /// Last accepted smpCnt, or None before the first admitted sample.
    #[must_use]
    pub const fn last_sample_count(&self) -> Option<u16> {
        self.last_sample_count
    }

    /// Returns the cumulative count of accepted advancing samples.
    #[must_use]
    pub const fn accepted_samples(&self) -> u64 {
        self.accepted_samples
    }

    /// Returns the cumulative inferred missing-sample count.
    #[must_use]
    pub const fn missing_samples(&self) -> u64 {
        self.missing_samples
    }

    fn classify(&self, candidate: u16) -> SampledValuesObservation {
        let Some(current) = self.last_sample_count else {
            return SampledValuesObservation::Initial;
        };
        if candidate == current {
            return SampledValuesObservation::Duplicate;
        }
        let current = u32::from(current);
        let candidate = u32::from(candidate);
        let distance =
            (candidate + self.config.sample_count_wrap - current) % self.config.sample_count_wrap;
        if distance == 1 {
            if candidate == 0 {
                SampledValuesObservation::Rollover
            } else {
                SampledValuesObservation::Next
            }
        } else if distance < self.config.sample_count_wrap.div_ceil(2) {
            SampledValuesObservation::Gap {
                missing: distance - 1,
            }
        } else {
            SampledValuesObservation::OutOfOrder
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publisher_uses_caller_buffer_and_drift_free_rollover() {
        let mut publisher = SampledValuesPublisher::new(
            SampledValuesPublisherConfig {
                sample_period_ns: 10,
                sample_count_wrap: 3,
                max_sample_octets: 4,
                ..SampledValuesPublisherConfig::default()
            },
            100,
        )
        .expect("publisher");
        let mut buffer = [0u8; 4];
        let mut source = |count, scheduled, output: &mut [u8]| {
            output[0] = u8::try_from(count).expect("small count");
            output[1] = u8::try_from(scheduled % 256).expect("remainder");
            Ok::<_, &'static str>(2)
        };
        for expected in [0, 1, 2, 0] {
            let publication = publisher
                .poll(140, &mut buffer, &mut source)
                .expect("poll")
                .expect("late sample");
            assert_eq!(publication.sample_count, expected);
        }
        assert_eq!(publisher.next_due_ns(), 140);
    }

    #[test]
    fn acquisition_error_does_not_advance_publisher() {
        let mut publisher = SampledValuesPublisher::new(SampledValuesPublisherConfig::default(), 0)
            .expect("publisher");
        let mut output = [0u8; 8];
        let mut failing = |_count, _time, _output: &mut [u8]| Err("adc");
        assert_eq!(
            publisher.poll(0, &mut output, &mut failing),
            Err(SampledValuesPublisherError::Application("adc"))
        );
        assert_eq!(publisher.sample_count(), 0);
        assert_eq!(publisher.next_due_ns(), 0);
    }

    #[test]
    fn subscriber_tracks_gap_duplicate_order_and_rollover() {
        let mut subscriber = SampledValuesSubscriber::new(SampledValuesSubscriberConfig {
            sample_count_wrap: 8,
            ..SampledValuesSubscriberConfig::default()
        })
        .expect("subscriber");
        let classify = |subscriber: &mut SampledValuesSubscriber, count| {
            subscriber.receive(SampledValuesMessage {
                sample_count: count,
                configuration_revision: 1,
                reference_time_ns: None,
                synchronization: SampleSynchronization::Global,
                sample: &[0; 4],
            })
        };
        assert_eq!(
            classify(&mut subscriber, 6),
            SampledValuesReceiveOutcome::Accepted(SampledValuesObservation::Initial)
        );
        assert_eq!(
            classify(&mut subscriber, 0),
            SampledValuesReceiveOutcome::Accepted(SampledValuesObservation::Gap { missing: 1 })
        );
        assert_eq!(
            classify(&mut subscriber, 0),
            SampledValuesReceiveOutcome::Accepted(SampledValuesObservation::Duplicate)
        );
        assert_eq!(
            classify(&mut subscriber, 7),
            SampledValuesReceiveOutcome::Accepted(SampledValuesObservation::OutOfOrder)
        );
        for count in 1..=7 {
            let _ = classify(&mut subscriber, count);
        }
        assert_eq!(
            classify(&mut subscriber, 0),
            SampledValuesReceiveOutcome::Accepted(SampledValuesObservation::Rollover)
        );
        assert_eq!(subscriber.missing_samples(), 1);
    }
}
