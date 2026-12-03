//! Explicit per-source/key-generation sliding replay admission.
use crate::{SessionError, SessionHeader};
/// Application-established source and key epoch, independent of unauthenticated wire metadata.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReplayScope {
    /// Source identity established by the ingress/engineering policy.
    pub source: u64,
    /// Installed security-association key ID.
    pub key_id: u32,
    /// Original local key-generation identity, including key-ID reuse protection.
    pub generation: u64,
}
impl core::fmt::Debug for ReplayScope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplayScope { .. }")
    }
}

/// Complete replay state for trusted application persistence.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReplaySnapshot {
    /// Original admitted source and key generation.
    pub scope: ReplayScope,
    /// Highest sequence in this snapshot.
    pub highest: Option<u32>,
    /// Bit zero marks the highest sequence; bit N marks the sequence N positions older.
    pub seen: u64,
}
impl core::fmt::Debug for ReplaySnapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplaySnapshot { .. }")
    }
}

/// Fixed 64-sequence window. A new authenticated key epoch needs a new window.
/// No implicit wrap, wall-clock reset or packet-driven source/key migration is accepted.
pub struct ReplayWindow {
    scope: ReplayScope,
    highest: Option<u32>,
    seen: u64,
}
impl core::fmt::Debug for ReplayWindow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReplayWindow { .. }")
    }
}

impl ReplayWindow {
    /// Restore a trusted checkpoint for the exact admitted scope.
    ///
    /// # Errors
    /// Foreign source/key generation or an impossible bitmap.
    pub fn from_snapshot(
        scope: ReplayScope,
        snapshot: ReplaySnapshot,
    ) -> Result<Self, SessionError> {
        if snapshot.scope != scope {
            return Err(SessionError::Key);
        }
        match snapshot.highest {
            None if snapshot.seen == 0 => {}
            Some(highest)
                if snapshot.seen & 1 != 0
                    && (highest >= 63 || snapshot.seen >> (highest + 1) == 0) => {}
            _ => return Err(SessionError::Format),
        }
        Ok(Self {
            scope,
            highest: snapshot.highest,
            seen: snapshot.seen,
        })
    }

    /// Copy committed state for trusted persistence.
    pub const fn snapshot(&self) -> ReplaySnapshot {
        ReplaySnapshot {
            scope: self.scope,
            highest: self.highest,
            seen: self.seen,
        }
    }

    pub(crate) fn covers(&self, floor: &Self) -> bool {
        let Some(floor_highest) = floor.highest else {
            return true;
        };
        let Some(advance) = self
            .highest
            .and_then(|highest| highest.checked_sub(floor_highest))
        else {
            return false;
        };
        // Entries shifted past the window are already rejected by age.
        let required = floor.seen.checked_shl(advance).unwrap_or(0);
        self.seen & required == required
    }
    /// Start an explicit original source/key epoch without accepting any packet.
    pub const fn new(scope: ReplayScope) -> Self {
        Self {
            scope,
            highest: None,
            seen: 0,
        }
    }
    /// Prepare replay admission after successful full decode/authentication and source checks.
    /// Dropping this exclusive token preserves the window; commit only after consumer admission.
    /// # Errors
    /// Source/key/generation mismatch, duplicate or sequence older than the retained window.
    pub fn prepare(
        &mut self,
        scope: ReplayScope,
        header: SessionHeader,
    ) -> Result<PreparedReplay<'_>, SessionError> {
        if scope != self.scope || header.key_id != scope.key_id {
            return Err(SessionError::Key);
        }
        let (highest, seen) = match self.highest {
            None => (header.sequence, 1),
            Some(highest) if header.sequence > highest => {
                let advance = header.sequence - highest;
                (
                    header.sequence,
                    if advance >= 64 {
                        1
                    } else {
                        (self.seen << advance) | 1
                    },
                )
            }
            Some(highest) => {
                let age = highest - header.sequence;
                if age >= 64 || self.seen & (1u64 << age) != 0 {
                    return Err(SessionError::Replay);
                }
                (highest, self.seen | (1u64 << age))
            }
        };
        Ok(PreparedReplay {
            window: self,
            highest,
            seen,
        })
    }
    /// Highest committed sequence, never a merely staged/invalid packet.
    pub const fn highest(&self) -> Option<u32> {
        self.highest
    }
    /// Exact local source/key generation retained by this window.
    pub const fn scope(&self) -> ReplayScope {
        self.scope
    }
    /// Install a strictly newer local generation for the same trusted source.
    /// Key IDs may be reused only with fresh key material and advancing generation. Local
    /// generation is not wire-authenticated: resetting under the same key/ID permits old replay.
    /// No packet or timer triggers this. The application independently admits replacement keys.
    /// # Errors
    /// Foreign source or non-advancing generation; the original window remains unchanged.
    pub fn advance_scope(&mut self, scope: ReplayScope) -> Result<(), SessionError> {
        if scope.source != self.scope.source || scope.generation <= self.scope.generation {
            return Err(SessionError::Key);
        }
        self.scope = scope;
        self.highest = None;
        self.seen = 0;
        Ok(())
    }
}
/// Exclusive replay reservation; it owns no packet and performs no callbacks or allocation.
#[must_use = "Commit only after whole consumer admission; dropping preserves replay state"]
pub struct PreparedReplay<'a> {
    window: &'a mut ReplayWindow,
    highest: u32,
    seen: u64,
}
impl PreparedReplay<'_> {
    pub(crate) const fn previous_snapshot(&self) -> ReplaySnapshot {
        self.window.snapshot()
    }

    /// Copy the state that would result from committing this admission.
    pub const fn snapshot(&self) -> ReplaySnapshot {
        ReplaySnapshot {
            scope: self.window.scope,
            highest: Some(self.highest),
            seen: self.seen,
        }
    }
    /// Infallibly publish the already checked window state.
    pub fn commit(self) {
        self.window.highest = Some(self.highest);
        self.window.seen = self.seen;
    }
}
