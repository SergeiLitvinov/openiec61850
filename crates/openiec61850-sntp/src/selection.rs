//! Bounded application policy over unauthenticated measurements, not NTP clock discipline.
use crate::Sample;
use core::{error::Error, fmt};

/// A measurement and its receipt time in the caller's stable monotonic clock domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation {
    /// Validated protocol measurement; source identity is the caller's stable slot index.
    pub sample: Sample,
    /// Monotonic receipt time, in milliseconds.
    pub received_ms: u64,
}

/// Explicit quality/age/consistency policy. This does not authenticate a source or prove accuracy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectionPolicy {
    /// Minimum simultaneously overlapping uncertainty intervals, nonzero.
    pub min_agree: usize,
    /// Maximum measurement age in milliseconds, nonzero.
    pub max_age_ms: u64,
    /// Maximum uncertainty radius in unsigned 32.32 seconds, nonzero.
    pub max_distance_q32: u64,
    /// Local oscillator uncertainty growth in parts per million, at most one million.
    pub oscillator_ppm: u32,
}
impl SelectionPolicy {
    /// Whether this policy is meaningful for the fixed number of configured slots.
    pub const fn is_valid(self, sources: usize) -> bool {
        self.min_agree != 0
            && self.min_agree <= sources
            && self.max_age_ms != 0
            && self.max_distance_q32 != 0
            && self.oscillator_ppm <= 1_000_000
    }
}

/// Selected original measurement; no synthetic timestamp or clock write is produced.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selection {
    /// Stable index in the configured source array.
    pub source: usize,
    /// Original measurement, retaining its receipt time for subsequent freshness checks.
    pub observation: Observation,
    /// Number of intervals overlapping at the selected consistency witness.
    pub agreeing: usize,
    /// Selected source's age-adjusted uncertainty radius in unsigned 32.32 seconds.
    pub distance_q32: u64,
}

/// Selection refusal; measurements are never used to adjust the host clock implicitly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionError {
    /// Invalid limits or quorum greater than the configured slot count.
    Policy,
    /// Too few fresh, structurally valid measurements within the quality limits.
    Insufficient,
    /// Eligible sources do not reach the configured overlap quorum.
    Disagreement,
    /// Disjoint groups reach the same maximal overlap; no arbitrary group is trusted.
    Ambiguous,
    /// A supplied observation is from the future in this monotonic clock domain.
    ClockRegression,
}
impl fmt::Display for SelectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Policy => "invalid SNTP selection policy",
            Self::Insufficient => "insufficient fresh SNTP measurements within quality limits",
            Self::Disagreement => "SNTP sources do not reach the configured overlap quorum",
            Self::Ambiguous => "SNTP source groups have equal conflicting support",
            Self::ClockRegression => "SNTP observation receipt time is in the future",
        })
    }
}
impl Error for SelectionError {}

#[derive(Clone, Copy)]
struct Interval {
    lower: i128,
    upper: i128,
    radius: u64,
}
impl SelectionPolicy {
    fn interval(self, observation: Observation, now: u64) -> Option<Interval> {
        let s = observation.sample;
        let age = now.checked_sub(observation.received_ms)?;
        if age > self.max_age_ms
            || s.leap > 2
            || !(1..=15).contains(&s.stratum)
            || crate::wire::server_elapsed(s.receive, s.transmit).is_err()
            || s.destination.0 == 0
            || s.delay_q32 < 0
            || s.root_delay_q16 < 0
        {
            return None;
        }
        // Round uncertainty upwards. u128 contains even u64 age * 1e6 ppm * 2^32.
        let growth = (u128::from(age) * u128::from(self.oscillator_ppm) * (1_u128 << 32))
            .div_ceil(1_000_000_000);
        let radius = u128::from(s.delay_q32.unsigned_abs()).div_ceil(2)
            + ((u128::from(s.root_delay_q16.unsigned_abs()) << 16).div_ceil(2))
            + (u128::from(s.root_dispersion_q16) << 16)
            + growth;
        let radius = u64::try_from(radius).ok()?;
        if radius > self.max_distance_q32 {
            return None;
        }
        let offset = i128::from(s.offset_q32);
        Some(Interval {
            lower: offset - i128::from(radius),
            upper: offset + i128::from(radius),
            radius,
        })
    }

    /// Select a unique maximal overlapping group, then its least uncertain source.
    /// Ties within that group use stratum, delay and finally stable array index.
    /// Missing/stale/poor-quality sources never shrink the configured quorum. Future
    /// receipt times reject the entire snapshot. Complexity O(N²), auxiliary stack O(1), no I/O.
    /// Offsets must share the same unchanged local wall-clock domain throughout collection.
    /// This explicit application policy is not the RFC 5905 filter/cluster/discipline algorithm.
    /// # Errors
    /// Invalid policy, regressed clock, inadequate quality/quorum or ambiguous groups.
    pub fn select<const N: usize>(
        self,
        observations: &[Option<Observation>; N],
        now_ms: u64,
    ) -> Result<Selection, SelectionError> {
        self.select_slice(observations, now_ms)
    }
    /// Runtime-sized snapshot using the same policy as `select`, without scratch allocation.
    /// Storage length is the configured source count, including missing observations.
    /// # Errors
    /// Same quality, age, clock, quorum and ambiguity refusals as `select`.
    pub fn select_slice(
        self,
        observations: &[Option<Observation>],
        now_ms: u64,
    ) -> Result<Selection, SelectionError> {
        match self.select_with_checkpoint(observations, now_ms, || {
            Ok::<_, core::convert::Infallible>(())
        }) {
            Ok(selection) => selection,
            Err(never) => match never {},
        }
    }

    pub(crate) fn select_with_checkpoint<E>(
        self,
        observations: &[Option<Observation>],
        now_ms: u64,
        mut checkpoint: impl FnMut() -> Result<(), E>,
    ) -> Result<Result<Selection, SelectionError>, E> {
        if !self.is_valid(observations.len()) {
            return Ok(Err(SelectionError::Policy));
        }
        if observations
            .iter()
            .flatten()
            .any(|o| o.received_ms > now_ms)
        {
            return Ok(Err(SelectionError::ClockRegression));
        }
        let intervals = || {
            observations
                .iter()
                .filter_map(|o| o.and_then(|o| self.interval(o, now_ms)))
        };
        if intervals().count() < self.min_agree {
            return Ok(Err(SelectionError::Insufficient));
        }
        let mut count = 0;
        let mut witness = 0;
        let mut peak_upper = i128::MIN;
        let mut ambiguous = false;
        // Iterate endpoints in arbitrary order; merge connected maximal regions by tracking
        // both bounds, so source-array permutation cannot resolve a conflicting tie.
        let mut peak_lower = i128::MAX;
        for interval in intervals() {
            checkpoint()?;
            let point = interval.lower;
            let mut overlap = 0;
            let mut upper = i128::MAX;
            for other in intervals() {
                if other.lower <= point && point <= other.upper {
                    overlap += 1;
                    upper = upper.min(other.upper);
                }
            }
            if overlap > count {
                count = overlap;
                witness = point;
                peak_lower = point;
                peak_upper = upper;
                ambiguous = false;
            } else if overlap == count {
                if point > peak_upper || upper < peak_lower {
                    ambiguous = true;
                }
                peak_lower = peak_lower.min(point);
                peak_upper = peak_upper.max(upper);
            }
        }
        if count < self.min_agree {
            return Ok(Err(SelectionError::Disagreement));
        }
        if ambiguous {
            return Ok(Err(SelectionError::Ambiguous));
        }
        let selected = observations
            .iter()
            .enumerate()
            .filter_map(|(i, observation)| {
                let observation = (*observation)?;
                let interval = self.interval(observation, now_ms)?;
                (interval.lower <= witness && witness <= interval.upper).then_some((
                    i,
                    observation,
                    interval,
                ))
            })
            .min_by_key(|(i, o, v)| (v.radius, o.sample.stratum, o.sample.delay_q32, *i));
        Ok(selected
            .map(|(source, observation, interval)| Selection {
                source,
                observation,
                agreeing: count,
                distance_q32: interval.radius,
            })
            .ok_or(SelectionError::Insufficient))
    }
}
