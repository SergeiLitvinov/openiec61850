//! Application-supplied, authenticated key grants and trusted clock samples.
use super::{Authenticated, E, Protection, RustCryptoKey, Stream, policy};
use crate::{GroupKeyProvider, ScheduledTrafficKey};

/// Simultaneous readings from trusted clocks. Pass None when clock trust is lost.
#[derive(Clone, Copy)]
pub struct ClockSample {
    /// UTC milliseconds since the Unix epoch.
    pub utc_ms: u64,
    /// Milliseconds since a stable local origin, including time asleep.
    pub monotonic_ms: u64,
}

/// A finite grant from an already authenticated group authority.
pub struct Grant<'k> {
    /// Borrowed traffic key scoped to this stream.
    pub key: RustCryptoKey<'k>,
    /// First valid Unix second, also carried in the extension.
    pub starts: u32,
    /// First invalid Unix second.
    pub ends: u32,
}

/// Failure to install or use a scheduled key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduleError {
    /// Missing clock, regression or excessive cumulative divergence.
    Clock,
    /// No active grant, stale update or inconsistent schedule.
    Grant,
    /// L2 codec or cryptographic failure.
    Packet(E),
}

struct Active<'k> {
    key: RustCryptoKey<'k>,
    starts: u32,
    replacement: Option<u32>,
}

impl<'k> Grant<'k> {
    fn schedule(
        self,
        replacement: Option<u32>,
    ) -> Result<ScheduledTrafficKey<Active<'k>>, ScheduleError> {
        policy(&self.key).map_err(ScheduleError::Packet)?;
        if self.ends <= self.starts {
            return Err(ScheduleError::Grant);
        }
        ScheduledTrafficKey::new(
            Active {
                key: self.key,
                starts: self.starts,
                replacement,
            },
            0,
            self.starts,
            self.ends,
        )
        .map_err(|_| ScheduleError::Grant)
    }
}

/// One L2 stream, with current and optional replacement keys and no allocation.
/// Persist the authority revision floor outside the process. The caller still owns
/// key erasure, GMAC IV uniqueness, source admission and per-stream replay state.
pub struct ManagedStream<'k> {
    ether_type: u16,
    app_id: u16,
    keys: GroupKeyProvider<(), Active<'k>, 1>,
    anchor: ClockSample,
    last: ClockSample,
    max_drift_ms: u64,
    fault: bool,
}

impl<'k> ManagedStream<'k> {
    /// Start empty with the restored authority revision and trusted clock anchor.
    /// # Errors
    /// Unsupported inner EtherType.
    pub fn new(
        ether_type: u16,
        app_id: u16,
        revision: u64,
        anchor: ClockSample,
        max_drift_ms: u64,
    ) -> Result<Self, ScheduleError> {
        if !matches!(ether_type, 0x88b8 | 0x88ba) {
            return Err(ScheduleError::Packet(E::Kind));
        }
        Ok(Self {
            ether_type,
            app_id,
            keys: GroupKeyProvider::new([((), revision)]).map_err(|_| ScheduleError::Grant)?,
            anchor,
            last: anchor,
            max_drift_ms,
            fault: false,
        })
    }

    /// Last accepted install or withdrawal revision. Persist before using the update.
    pub fn revision(&self) -> u64 {
        self.keys.revisions()[0].1
    }

    /// Atomically replace the complete authenticated schedule. The next grant
    /// permanently supersedes the first on activation, even when it expires first.
    /// # Errors
    /// Clock fault, stale revision, unsupported key, invalid lifetime or key order.
    pub fn install(
        &mut self,
        revision: u64,
        first: Grant<'k>,
        next: Option<Grant<'k>>,
    ) -> Result<(), ScheduleError> {
        if self.fault {
            return Err(ScheduleError::Clock);
        }
        if next.as_ref().is_some_and(|n| {
            n.key.key_id() == first.key.key_id()
                || n.starts <= first.starts
                || n.starts > first.ends
                || n.starts - first.starts > i32::MAX.unsigned_abs()
        }) {
            return Err(ScheduleError::Grant);
        }
        let current = first.schedule(next.as_ref().map(|n| n.starts))?;
        let future = next.map(|grant| grant.schedule(None)).transpose()?;
        self.keys
            .install(&(), revision, current, future)
            .map_err(|_| ScheduleError::Grant)
    }

    /// Withdraw both keys, even after clock failure.
    /// # Errors
    /// Revision does not advance the trusted floor.
    pub fn withdraw(&mut self, revision: u64) -> Result<(), ScheduleError> {
        self.keys
            .withdraw(&(), revision)
            .map_err(|_| ScheduleError::Grant)
    }

    fn select(
        &mut self,
        sample: Option<ClockSample>,
    ) -> Result<(Stream, &Active<'k>, u64), ScheduleError> {
        let Some(now) = sample.filter(|t| {
            !self.fault
                && t.utc_ms >= self.last.utc_ms
                && t.monotonic_ms >= self.last.monotonic_ms
                && (t.utc_ms - self.anchor.utc_ms)
                    .abs_diff(t.monotonic_ms - self.anchor.monotonic_ms)
                    <= self.max_drift_ms
        }) else {
            self.fault = true;
            return Err(ScheduleError::Clock);
        };
        self.last = now;
        let active = self
            .keys
            .key_at(&(), now.utc_ms)
            .ok_or(ScheduleError::Grant)?;
        Ok((
            Stream {
                ether_type: self.ether_type,
                app_id: self.app_id,
                current_key_time: active.starts,
            },
            active,
            now.utc_ms,
        ))
    }

    /// Authenticate with the locally active key. A missing or discontinuous clock
    /// latches a fault until the stream is rebuilt from trusted state.
    /// # Errors
    /// Clock fault, no active grant, invalid IV or packet encoding failure.
    pub fn protect(
        &mut self,
        now: Option<ClockSample>,
        iv: Option<&[u8; 16]>,
        apdu: &[u8],
        output: &mut [u8],
    ) -> Result<usize, ScheduleError> {
        let (stream, active, ms) = self.select(now)?;
        let next = match active.replacement {
            None => -1,
            Some(start) => {
                i32::try_from(u64::from(start) - ms / 1000).map_err(|_| ScheduleError::Grant)?
            }
        };
        stream
            .protect(&active.key, next, iv, apdu, output)
            .map_err(ScheduleError::Packet)
    }

    /// Verify with the locally active key only. Check APDU freshness separately.
    /// # Errors
    /// Clock fault, no active grant, unexpected stream or authentication failure.
    pub fn verify<'p>(
        &mut self,
        now: Option<ClockSample>,
        packet: &'p [u8],
    ) -> Result<Authenticated<'p>, ScheduleError> {
        let (stream, active, _) = self.select(now)?;
        stream
            .verify(&active.key, packet)
            .map_err(ScheduleError::Packet)
    }
}
