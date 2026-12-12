//! Strict per-stream laboratory replay checks after L2 authentication.
//! The caller pins stream identity and validates UTC quality and freshness against
//! its trusted clock, including on cold start. Keep one state across key rotations.
//! Do not commit observations until application schema and identity checks pass.
use crate::{
    apdu::{GoosePdu, SampledValuesPdu},
    goose::{
        GooseError, GooseObservation, GooseReceiveOutcome, GooseSubscriber, GooseSubscriberConfig,
    },
    sampled_values::{
        SampledValuesObservation as Obs, SampledValuesReceiveOutcome as Outcome,
        SampledValuesSubscriber, SampledValuesSubscriberConfig, SampledValuesSubscriberError,
    },
};

/// Monotonic state-change timestamps and existing serial-number and TTL policy.
pub struct GooseReplay {
    subscriber: GooseSubscriber,
    last: Option<[u8; 8]>,
}

impl GooseReplay {
    /// Start a new trust epoch. Never reset on untrusted traffic or TTL expiry.
    /// # Errors
    /// Invalid subscriber configuration.
    pub fn new(config: GooseSubscriberConfig, now_ms: u64) -> Result<Self, GooseError> {
        Ok(Self {
            subscriber: GooseSubscriber::new(config, now_ms)?,
            last: None,
        })
    }

    /// Check a previously authenticated and source-matched GOOSE APDU.
    /// A retransmission must retain the exact event timestamp. Only a strictly
    /// later event time may advance the state. Refusal leaves the TTL unchanged.
    #[must_use]
    pub fn accept(&mut self, pdu: &GoosePdu<'_>, now_ms: u64) -> Option<GooseObservation> {
        let mut candidate = self.subscriber.clone();
        let GooseReceiveOutcome::Accepted(observation) =
            candidate.receive(pdu.message(), now_ms).ok()?
        else {
            return None;
        };
        match (observation, self.last) {
            (GooseObservation::InitialState, None) => {}
            (GooseObservation::StateChange, Some(last)) if pdu.timestamp[..7] > last[..7] => {}
            (GooseObservation::Retransmission, Some(last)) if *pdu.timestamp == last => {}
            _ => return None,
        }
        self.subscriber = candidate;
        self.last = Some(*pdu.timestamp);
        Some(observation)
    }

    /// Check expiry without discarding sequence or event time.
    /// # Errors
    /// The caller clock moved backwards.
    pub fn poll_expired(&mut self, now_ms: u64) -> Result<bool, GooseError> {
        self.subscriber.poll_expired(now_ms)
    }
}

/// One authenticated SV stream with atomic multi-ASDU sequence checks.
pub struct SvReplay {
    subscriber: SampledValuesSubscriber,
    last: Option<[u8; 8]>,
}

impl SvReplay {
    /// Start a new trust epoch.
    /// # Errors
    /// Invalid counter modulus or sample limit.
    pub fn new(
        config: SampledValuesSubscriberConfig,
    ) -> Result<Self, SampledValuesSubscriberError> {
        Ok(Self {
            subscriber: SampledValuesSubscriber::new(config)?,
            last: None,
        })
    }

    /// Require increasing send time and advancing sample counts across the
    /// entire PDU. Accept forward gaps and configured counter rollover.
    /// The last octet of UTC time describes clock quality, not elapsed time.
    #[must_use]
    pub fn accept(&mut self, timestamp: [u8; 8], pdu: SampledValuesPdu<'_>) -> bool {
        if self.last.is_some_and(|last| timestamp[..7] <= last[..7]) {
            return false;
        }
        let mut candidate = self.subscriber.clone();
        for row in pdu.asdus() {
            let Ok(asdu) = row else { return false };
            if !matches!(
                candidate.receive(asdu.message()),
                Outcome::Accepted(Obs::Initial | Obs::Next | Obs::Rollover | Obs::Gap { .. })
            ) {
                return false;
            }
        }
        self.subscriber = candidate;
        self.last = Some(timestamp);
        true
    }

    /// Inspect committed counts and gap statistics.
    pub const fn subscriber(&self) -> &SampledValuesSubscriber {
        &self.subscriber
    }
}
