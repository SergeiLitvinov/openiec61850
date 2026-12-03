//! Runtime-independent GOOSE publisher and subscriber state machines.
//!
//! Standard baseline: IEC 61850-8-1:2011+A1:2020 CSV, Edition 2.1.
//! Verification: `PROVISIONAL`.

use core::error::Error;
use core::fmt;

/// Publisher retransmission and identity policy. Time values are milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GoosePublisherConfig {
    /// SCL configuration revision advertised in every message.
    pub configuration_revision: u32,
    /// First retransmission delay after a state change.
    pub minimum_interval_ms: u64,
    /// Steady-state retransmission delay.
    pub maximum_interval_ms: u64,
    /// Multiplier applied to the next interval to form `timeAllowedToLive`.
    pub time_allowed_to_live_multiplier: u32,
    /// Simulation flag advertised by this publisher.
    pub simulation: bool,
    /// Needs-commissioning flag advertised by this publisher.
    pub needs_commissioning: bool,
}

impl Default for GoosePublisherConfig {
    fn default() -> Self {
        Self {
            configuration_revision: 1,
            minimum_interval_ms: 4,
            maximum_interval_ms: 1_000,
            time_allowed_to_live_multiplier: 2,
            simulation: false,
            needs_commissioning: false,
        }
    }
}

/// Metadata needed to encode one GOOSE transmission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GooseTransmission {
    /// State number; changes when application data changes.
    pub state_number: u32,
    /// Sequence number within the current state.
    pub sequence_number: u32,
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Receiver validity interval in milliseconds.
    pub time_allowed_to_live_ms: u32,
    /// Simulation flag.
    pub simulation: bool,
    /// Needs-commissioning flag.
    pub needs_commissioning: bool,
}

/// GOOSE scheduling or configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GooseError {
    /// Interval policy is zero, inverted, or has a zero TTL multiplier.
    InvalidConfiguration,
    /// Caller-provided monotonic time moved backwards.
    TimeRegression,
    /// Deadline or TTL arithmetic overflowed.
    TimeOverflow,
}

impl fmt::Display for GooseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => formatter.write_str("invalid GOOSE configuration"),
            Self::TimeRegression => formatter.write_str("GOOSE monotonic time moved backwards"),
            Self::TimeOverflow => formatter.write_str("GOOSE time arithmetic overflow"),
        }
    }
}

impl Error for GooseError {}

/// Deterministic, allocation-free GOOSE retransmission scheduler.
/// The default zero-length storage uses the original bounded exponential policy;
/// [`GoosePublisher::with_curve`] stores an explicit curve inline.
#[derive(Clone, Debug)]
pub struct GoosePublisher<const N: usize = 0> {
    curve_ms: [u64; N],
    curve_index: usize,
    config: GoosePublisherConfig,
    state_number: u32,
    sequence_number: u32,
    interval_ms: u64,
    next_due_ms: u64,
    last_now_ms: u64,
}

impl GoosePublisher {
    /// Creates a publisher whose initial state is immediately due.
    ///
    /// # Errors
    ///
    /// Returns [`GooseError::InvalidConfiguration`] for an invalid interval policy.
    pub fn new(config: GoosePublisherConfig, now_ms: u64) -> Result<Self, GooseError> {
        validate_publisher_config(config)?;
        Ok(Self {
            curve_ms: [],
            curve_index: 0,
            config,
            state_number: 1,
            sequence_number: 0,
            interval_ms: config.minimum_interval_ms,
            next_due_ms: now_ms,
            last_now_ms: now_ms,
        })
    }

    /// Creates an allocation-free publisher with caller-owned timing policy copied inline.
    ///
    /// Each entry is the delay after one accepted transmission, starting with the initial
    /// transmission. The final entry repeats indefinitely. State changes restart at entry
    /// zero. Entries may decrease or repeat, but must lie within the configured min/max
    /// bounds. Late polling sends once and schedules relative to the accepted poll time;
    /// it does not replay missed transmissions. TTL is this delay times the configured
    /// multiplier. This is an application policy, not an IEC-prescribed timing table.
    ///
    /// # Errors
    /// Returns invalid configuration for an empty curve, invalid configuration or any
    /// out-of-bounds entry. No allocation or I/O occurs.
    pub fn with_curve<const N: usize>(
        config: GoosePublisherConfig,
        now_ms: u64,
        intervals_ms: [u64; N],
    ) -> Result<GoosePublisher<N>, GooseError> {
        validate_publisher_config(config)?;
        if N == 0
            || intervals_ms.iter().any(|&interval| {
                interval < config.minimum_interval_ms || interval > config.maximum_interval_ms
            })
        {
            return Err(GooseError::InvalidConfiguration);
        }
        Ok(GoosePublisher {
            curve_ms: intervals_ms,
            curve_index: 0,
            config,
            state_number: 1,
            sequence_number: 0,
            interval_ms: intervals_ms[0],
            next_due_ms: now_ms,
            last_now_ms: now_ms,
        })
    }
}

impl<const N: usize> GoosePublisher<N> {
    /// Announces changed application data and schedules an immediate transmission.
    ///
    /// `stNum` uses serial-number rollover and skips zero. `sqNum` restarts at zero.
    ///
    /// # Errors
    ///
    /// Returns [`GooseError::TimeRegression`] if `now_ms` moved backwards.
    pub fn state_changed(&mut self, now_ms: u64) -> Result<(), GooseError> {
        self.validate_time(now_ms)?;
        self.state_number = next_nonzero(self.state_number);
        self.sequence_number = 0;
        self.curve_index = 0;
        self.interval_ms = if N == 0 {
            self.config.minimum_interval_ms
        } else {
            self.curve_ms[0]
        };
        self.next_due_ms = now_ms;
        self.last_now_ms = now_ms;
        Ok(())
    }

    /// Emits metadata when a transmission is due and advances the retransmission schedule.
    ///
    /// # Errors
    ///
    /// Returns a time regression or arithmetic error without advancing protocol state.
    pub fn poll(&mut self, now_ms: u64) -> Result<Option<GooseTransmission>, GooseError> {
        Ok(self.prepare(now_ms)?.commit())
    }

    /// Prepare a poll without advancing this scheduler. Encode/send the due metadata,
    /// then commit after host acceptance; drop/discard on output or transport refusal.
    /// The exclusive borrow prevents intervening state changes and foreign/stale commits.
    /// No allocation, clock read or I/O occurs. This does not snapshot application data.
    /// # Errors
    /// The same regression/overflow failures as poll, preserving original scheduler state.
    pub fn prepare(
        &mut self,
        now_ms: u64,
    ) -> Result<crate::PreparedPublisherPoll<'_, Self, GooseTransmission>, GooseError> {
        let mut candidate = self.clone();
        let transmission = candidate.poll_advance(now_ms)?;
        Ok(crate::PreparedPublisherPoll::new(
            self,
            candidate,
            transmission,
        ))
    }

    fn poll_advance(&mut self, now_ms: u64) -> Result<Option<GooseTransmission>, GooseError> {
        self.validate_time(now_ms)?;
        if now_ms < self.next_due_ms {
            self.last_now_ms = now_ms;
            return Ok(None);
        }
        let next_curve_index = if N == 0 {
            0
        } else {
            self.curve_index.saturating_add(1).min(N - 1)
        };
        let next_interval = if N == 0 {
            self.interval_ms
                .saturating_mul(2)
                .min(self.config.maximum_interval_ms)
        } else {
            self.curve_ms[next_curve_index]
        };
        let next_due_ms = now_ms
            .checked_add(self.interval_ms)
            .ok_or(GooseError::TimeOverflow)?;
        let ttl_interval = if N == 0 {
            next_interval
        } else {
            self.interval_ms
        };
        let ttl = ttl_interval
            .checked_mul(u64::from(self.config.time_allowed_to_live_multiplier))
            .ok_or(GooseError::TimeOverflow)?;
        let time_allowed_to_live_ms = u32::try_from(ttl).map_err(|_| GooseError::TimeOverflow)?;
        let transmission = self.take_transmission(time_allowed_to_live_ms);
        self.curve_index = next_curve_index;
        self.interval_ms = next_interval;
        self.next_due_ms = next_due_ms;
        self.last_now_ms = now_ms;
        Ok(Some(transmission))
    }

    fn take_transmission(&mut self, time_allowed_to_live_ms: u32) -> GooseTransmission {
        let transmission = GooseTransmission {
            state_number: self.state_number,
            sequence_number: self.sequence_number,
            configuration_revision: self.config.configuration_revision,
            time_allowed_to_live_ms,
            simulation: self.config.simulation,
            needs_commissioning: self.config.needs_commissioning,
        };
        self.sequence_number = next_nonzero(self.sequence_number);
        transmission
    }

    /// Returns the absolute next transmission deadline.
    #[must_use]
    pub const fn next_due_ms(&self) -> u64 {
        self.next_due_ms
    }

    fn validate_time(&self, now_ms: u64) -> Result<(), GooseError> {
        if now_ms < self.last_now_ms {
            return Err(GooseError::TimeRegression);
        }
        Ok(())
    }
}

/// Transactional GOOSE metadata publisher with application-controlled send timing.
///
/// Shares state/sequence handling with [`GoosePublisher`], but has no due-time policy.
/// Every successful preparation offers one transmission. It does not encode, send,
/// snapshot application data or read a clock. Storage is fixed and allocation-free.
#[derive(Clone, Debug)]
pub struct ManualGoosePublisher {
    publisher: GoosePublisher,
}

impl ManualGoosePublisher {
    /// Creates initial state 1, sequence 0 with the supplied identity and flags.
    /// Interval and multiplier fields are validated for consistency with the scheduler
    /// constructor, but manual sends use only their explicitly supplied TTL.
    /// # Errors
    /// Returns invalid configuration under the same rules as [`GoosePublisher::new`].
    pub fn new(config: GoosePublisherConfig, now_ms: u64) -> Result<Self, GooseError> {
        Ok(Self {
            publisher: GoosePublisher::new(config, now_ms)?,
        })
    }

    /// Advances state (skipping zero) and resets the sequence to zero.
    /// The caller must ensure corresponding application data/timestamp consistency.
    /// # Errors
    /// Rejects regressing time without changing state.
    pub fn state_changed(&mut self, now_ms: u64) -> Result<(), GooseError> {
        self.publisher.state_changed(now_ms)
    }

    /// Offers a manual transmission without advancing the original publisher.
    /// Commit only after host acceptance; discard/drop permits an identical retry.
    /// TTL must be nonzero. Equal timestamps are allowed for explicitly requested bursts.
    /// The exclusive borrow prevents intervening state changes until commit/discard.
    /// # Errors
    /// Rejects zero TTL or regressing time without changing state.
    pub fn prepare(
        &mut self,
        now_ms: u64,
        time_allowed_to_live_ms: u32,
    ) -> Result<crate::PreparedPublisherPoll<'_, Self, GooseTransmission>, GooseError> {
        self.publisher.validate_time(now_ms)?;
        if time_allowed_to_live_ms == 0 {
            return Err(GooseError::InvalidConfiguration);
        }
        let mut candidate = self.clone();
        let transmission = candidate
            .publisher
            .take_transmission(time_allowed_to_live_ms);
        candidate.publisher.last_now_ms = now_ms;
        Ok(crate::PreparedPublisherPoll::new(
            self,
            candidate,
            Some(transmission),
        ))
    }
}

/// Metadata decoded from one GOOSE message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GooseMessage {
    /// State number.
    pub state_number: u32,
    /// Sequence number.
    pub sequence_number: u32,
    /// Configuration revision.
    pub configuration_revision: u32,
    /// Sender-provided validity interval in milliseconds.
    pub time_allowed_to_live_ms: u32,
    /// Simulation flag.
    pub simulation: bool,
    /// Needs-commissioning flag.
    pub needs_commissioning: bool,
}

/// Subscriber validation policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GooseSubscriberConfig {
    /// Required SCL configuration revision.
    pub configuration_revision: u32,
    /// Largest accepted `timeAllowedToLive`.
    pub maximum_time_allowed_to_live_ms: u32,
    /// Whether simulated messages are accepted.
    pub accept_simulation: bool,
    /// Whether messages marked as needing commissioning are accepted.
    pub accept_needs_commissioning: bool,
}

impl Default for GooseSubscriberConfig {
    fn default() -> Self {
        Self {
            configuration_revision: 1,
            maximum_time_allowed_to_live_ms: 60_000,
            accept_simulation: false,
            accept_needs_commissioning: false,
        }
    }
}

/// Classification of an observed GOOSE message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GooseObservation {
    /// First valid message for this subscriber.
    InitialState,
    /// A newer `stNum` with `sqNum == 0` changed application state.
    StateChange,
    /// A newer sequence within the current state refreshed validity.
    Retransmission,
    /// Exact duplicate; validity was not extended.
    Duplicate,
    /// Older or structurally inconsistent sequence; validity was not extended.
    OutOfOrder,
}

/// Subscriber rejection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GooseRejection {
    /// `confRev` differs from the configured SCL revision.
    ConfigurationRevision,
    /// Simulation traffic is disabled by policy.
    Simulation,
    /// Commissioning traffic is disabled by policy.
    NeedsCommissioning,
    /// TTL is zero or exceeds the configured bound.
    TimeAllowedToLive,
    /// Message state number is zero.
    ZeroStateNumber,
}

/// Accepted classification or policy rejection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GooseReceiveOutcome {
    /// Message was accepted/classified.
    Accepted(GooseObservation),
    /// Message failed subscriber policy and did not alter state.
    Rejected(GooseRejection),
}

/// Stateful GOOSE freshness, duplicate, ordering, and timeout tracker.
#[derive(Clone, Debug)]
pub struct GooseSubscriber {
    config: GooseSubscriberConfig,
    current: Option<(u32, u32)>,
    valid_until_ms: Option<u64>,
    last_now_ms: u64,
    expired: bool,
}

impl GooseSubscriber {
    /// Creates an empty subscriber.
    ///
    /// # Errors
    ///
    /// Returns [`GooseError::InvalidConfiguration`] for a zero TTL bound.
    pub fn new(config: GooseSubscriberConfig, now_ms: u64) -> Result<Self, GooseError> {
        if config.maximum_time_allowed_to_live_ms == 0 {
            return Err(GooseError::InvalidConfiguration);
        }
        Ok(Self {
            config,
            current: None,
            valid_until_ms: None,
            last_now_ms: now_ms,
            expired: false,
        })
    }

    /// Validates and classifies one message.
    ///
    /// Only initial state, state changes, and newer retransmissions refresh the TTL deadline.
    ///
    /// # Errors
    ///
    /// Returns a monotonic-time or deadline-overflow error without changing state.
    pub fn receive(
        &mut self,
        message: GooseMessage,
        now_ms: u64,
    ) -> Result<GooseReceiveOutcome, GooseError> {
        self.validate_time(now_ms)?;
        if let Some(rejection) = self.reject(message) {
            self.last_now_ms = now_ms;
            return Ok(GooseReceiveOutcome::Rejected(rejection));
        }
        let observation = match self.current {
            None => GooseObservation::InitialState,
            Some((state, sequence)) if message.state_number == state => {
                if message.sequence_number == sequence {
                    GooseObservation::Duplicate
                } else if serial_newer(message.sequence_number, sequence) {
                    GooseObservation::Retransmission
                } else {
                    GooseObservation::OutOfOrder
                }
            }
            // The first transmission of a newer state can be lost. A later
            // retransmission carries that same state and its complete DataSet.
            Some((state, _)) if serial_newer(message.state_number, state) => {
                GooseObservation::StateChange
            }
            Some(_) => GooseObservation::OutOfOrder,
        };
        if matches!(
            observation,
            GooseObservation::InitialState
                | GooseObservation::StateChange
                | GooseObservation::Retransmission
        ) {
            let valid_until_ms = now_ms
                .checked_add(u64::from(message.time_allowed_to_live_ms))
                .ok_or(GooseError::TimeOverflow)?;
            self.current = Some((message.state_number, message.sequence_number));
            self.valid_until_ms = Some(valid_until_ms);
            self.expired = false;
        }
        self.last_now_ms = now_ms;
        Ok(GooseReceiveOutcome::Accepted(observation))
    }

    /// Returns `true` once when the current state crosses its TTL deadline.
    ///
    /// # Errors
    ///
    /// Returns [`GooseError::TimeRegression`] if `now_ms` moved backwards.
    pub fn poll_expired(&mut self, now_ms: u64) -> Result<bool, GooseError> {
        self.validate_time(now_ms)?;
        self.last_now_ms = now_ms;
        if !self.expired
            && self
                .valid_until_ms
                .is_some_and(|deadline| now_ms >= deadline)
        {
            self.expired = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// Returns the current accepted `(stNum, sqNum)` pair.
    #[must_use]
    pub const fn current(&self) -> Option<(u32, u32)> {
        self.current
    }

    /// Exclusive TTL deadline in the caller's monotonic clock domain.
    pub const fn valid_until_ms(&self) -> Option<u64> {
        self.valid_until_ms
    }

    /// Whether expiry has been committed since the last fresh message.
    pub const fn is_expired(&self) -> bool {
        self.expired
    }

    fn reject(&self, message: GooseMessage) -> Option<GooseRejection> {
        if message.state_number == 0 {
            Some(GooseRejection::ZeroStateNumber)
        } else if message.configuration_revision != self.config.configuration_revision {
            Some(GooseRejection::ConfigurationRevision)
        } else if message.simulation && !self.config.accept_simulation {
            Some(GooseRejection::Simulation)
        } else if message.needs_commissioning && !self.config.accept_needs_commissioning {
            Some(GooseRejection::NeedsCommissioning)
        } else if message.time_allowed_to_live_ms == 0
            || message.time_allowed_to_live_ms > self.config.maximum_time_allowed_to_live_ms
        {
            Some(GooseRejection::TimeAllowedToLive)
        } else {
            None
        }
    }

    fn validate_time(&self, now_ms: u64) -> Result<(), GooseError> {
        if now_ms < self.last_now_ms {
            return Err(GooseError::TimeRegression);
        }
        Ok(())
    }
}

fn validate_publisher_config(config: GoosePublisherConfig) -> Result<(), GooseError> {
    if config.minimum_interval_ms == 0
        || config.maximum_interval_ms < config.minimum_interval_ms
        || config.time_allowed_to_live_multiplier == 0
    {
        return Err(GooseError::InvalidConfiguration);
    }
    match config
        .maximum_interval_ms
        .checked_mul(u64::from(config.time_allowed_to_live_multiplier))
    {
        Some(ttl) if u32::try_from(ttl).is_ok() => Ok(()),
        _ => Err(GooseError::InvalidConfiguration),
    }
}

const fn next_nonzero(value: u32) -> u32 {
    let next = value.wrapping_add(1);
    if next == 0 { 1 } else { next }
}

const fn serial_newer(candidate: u32, current: u32) -> bool {
    let distance = candidate.wrapping_sub(current);
    distance != 0 && distance < 0x8000_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_and_curve_share_counter_rollover() {
        let mut manual = ManualGoosePublisher::new(GoosePublisherConfig::default(), 0).unwrap();
        manual.publisher.state_number = u32::MAX;
        manual.publisher.sequence_number = u32::MAX;
        assert_eq!(
            manual
                .prepare(0, 1)
                .unwrap()
                .commit()
                .unwrap()
                .sequence_number,
            u32::MAX
        );
        assert_eq!(
            manual
                .prepare(0, 1)
                .unwrap()
                .commit()
                .unwrap()
                .sequence_number,
            1
        );
        manual.state_changed(0).unwrap();
        assert_eq!(
            manual.prepare(0, 1).unwrap().commit().unwrap().state_number,
            1
        );
        let mut curve =
            GoosePublisher::with_curve(GoosePublisherConfig::default(), 0, [4]).unwrap();
        curve.sequence_number = u32::MAX;
        assert_eq!(curve.poll(0).unwrap().unwrap().sequence_number, u32::MAX);
        assert_eq!(curve.poll(4).unwrap().unwrap().sequence_number, 1);
    }

    #[test]
    fn publisher_retransmits_with_bounded_exponential_schedule() {
        let mut publisher = GoosePublisher::new(
            GoosePublisherConfig {
                minimum_interval_ms: 4,
                maximum_interval_ms: 16,
                ..GoosePublisherConfig::default()
            },
            10,
        )
        .expect("publisher");
        let first = publisher.poll(10).expect("poll").expect("due");
        assert_eq!((first.state_number, first.sequence_number), (1, 0));
        assert_eq!(first.time_allowed_to_live_ms, 16);
        assert!(publisher.poll(13).expect("poll").is_none());
        assert_eq!(
            publisher
                .poll(14)
                .expect("poll")
                .expect("due")
                .sequence_number,
            1
        );
        assert_eq!(publisher.next_due_ms(), 22);
        publisher.state_changed(15).expect("change");
        let changed = publisher.poll(15).expect("poll").expect("due");
        assert_eq!((changed.state_number, changed.sequence_number), (2, 0));
    }

    #[test]
    fn subscriber_classifies_duplicate_order_and_timeout() {
        let mut subscriber =
            GooseSubscriber::new(GooseSubscriberConfig::default(), 0).expect("subscriber");
        let initial = GooseMessage {
            state_number: 1,
            sequence_number: 0,
            configuration_revision: 1,
            time_allowed_to_live_ms: 20,
            simulation: false,
            needs_commissioning: false,
        };
        assert_eq!(
            subscriber.receive(initial, 0),
            Ok(GooseReceiveOutcome::Accepted(
                GooseObservation::InitialState
            ))
        );
        assert_eq!(
            subscriber.receive(initial, 5),
            Ok(GooseReceiveOutcome::Accepted(GooseObservation::Duplicate))
        );
        assert!(!subscriber.poll_expired(19).expect("not expired"));
        assert!(subscriber.poll_expired(20).expect("expired"));
        assert!(!subscriber.poll_expired(21).expect("reported once"));
    }

    #[test]
    fn subscriber_recovers_a_new_state_when_its_first_frame_is_lost() {
        let mut subscriber = GooseSubscriber::new(GooseSubscriberConfig::default(), 0).unwrap();
        let old = GooseMessage {
            state_number: 7,
            sequence_number: 4,
            configuration_revision: 1,
            time_allowed_to_live_ms: 10,
            simulation: false,
            needs_commissioning: false,
        };
        subscriber.receive(old, 0).unwrap();
        let new = GooseMessage {
            state_number: 8,
            sequence_number: 2,
            ..old
        };
        assert_eq!(
            subscriber.receive(new, 9),
            Ok(GooseReceiveOutcome::Accepted(GooseObservation::StateChange))
        );
        for (frame, now) in [
            (old, 10),
            (
                GooseMessage {
                    sequence_number: 0,
                    ..new
                },
                12,
            ),
        ] {
            assert_eq!(
                subscriber.receive(frame, now),
                Ok(GooseReceiveOutcome::Accepted(GooseObservation::OutOfOrder))
            );
        }
        assert_eq!(subscriber.current(), Some((8, 2)));
        assert!(!subscriber.poll_expired(18).unwrap());
        assert!(subscriber.poll_expired(19).unwrap());
    }

    #[test]
    fn subscriber_clock_errors_preserve_the_previous_state_and_deadline() {
        let start = u64::MAX - 11;
        let mut subscriber = GooseSubscriber::new(GooseSubscriberConfig::default(), start).unwrap();
        let initial = GooseMessage {
            state_number: 1,
            sequence_number: 0,
            configuration_revision: 1,
            time_allowed_to_live_ms: 10,
            simulation: false,
            needs_commissioning: false,
        };
        subscriber.receive(initial, start).unwrap();
        let newer = GooseMessage {
            state_number: 2,
            sequence_number: 1,
            ..initial
        };
        assert_eq!(
            subscriber.receive(newer, start - 1),
            Err(GooseError::TimeRegression)
        );
        assert_eq!(
            subscriber.receive(newer, u64::MAX - 3),
            Err(GooseError::TimeOverflow)
        );
        assert_eq!(subscriber.current(), Some((1, 0)));
        assert!(!subscriber.poll_expired(u64::MAX - 5).unwrap());
        assert!(subscriber.poll_expired(u64::MAX - 1).unwrap());
        assert!(!subscriber.poll_expired(u64::MAX).unwrap());
    }

    #[test]
    fn subscriber_handles_rollover_and_rejects_bad_revision_atomically() {
        let mut subscriber =
            GooseSubscriber::new(GooseSubscriberConfig::default(), 0).expect("subscriber");
        let mut message = GooseMessage {
            state_number: u32::MAX,
            sequence_number: u32::MAX,
            configuration_revision: 1,
            time_allowed_to_live_ms: 10,
            simulation: false,
            needs_commissioning: false,
        };
        subscriber.receive(message, 0).expect("initial");
        message.sequence_number = 0;
        assert_eq!(
            subscriber.receive(message, 1),
            Ok(GooseReceiveOutcome::Accepted(
                GooseObservation::Retransmission
            ))
        );
        message.configuration_revision = 2;
        assert_eq!(
            subscriber.receive(message, 2),
            Ok(GooseReceiveOutcome::Rejected(
                GooseRejection::ConfigurationRevision
            ))
        );
        assert_eq!(subscriber.current(), Some((u32::MAX, 0)));
        message.configuration_revision = 1;
        message.state_number = 0;
        assert_eq!(
            subscriber.receive(message, 3),
            Ok(GooseReceiveOutcome::Rejected(
                GooseRejection::ZeroStateNumber
            ))
        );
        // The initial frame of state 1 was lost at rollover.
        message.state_number = 1;
        message.sequence_number = 2;
        assert_eq!(
            subscriber.receive(message, 4),
            Ok(GooseReceiveOutcome::Accepted(GooseObservation::StateChange))
        );
        for state in [u32::MAX, 0x8000_0001] {
            assert_eq!(
                subscriber.receive(
                    GooseMessage {
                        state_number: state,
                        ..message
                    },
                    5
                ),
                Ok(GooseReceiveOutcome::Accepted(GooseObservation::OutOfOrder))
            );
        }
        assert_eq!(subscriber.current(), Some((1, 2)));
        assert!(!subscriber.poll_expired(13).unwrap());
        assert!(subscriber.poll_expired(14).unwrap());
    }
}
