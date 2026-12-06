//! Activation and expiration bounds for an externally authenticated traffic key.
use crate::SessionError;

/// Caller-owned traffic key scheduled on a single monotonic millisecond clock.
/// Recheck before each protected operation, including a retry of pending output.
/// A restart requires a new authenticated schedule on the new clock origin.
pub struct ScheduledTrafficKey<K> {
    key: Option<K>,
    activates: u64,
    expires: Option<u64>,
}

impl<K> ScheduledTrafficKey<K> {
    /// Apply the activation delay and remaining lifetime received from the authority.
    /// Both durations are in seconds from receipt. Zero lifetime denotes no expiration.
    /// # Errors
    /// Rejects an empty validity interval or a deadline outside the clock range.
    pub fn new(
        key: K,
        received_ms: u64,
        delay_s: u32,
        lifetime_s: u32,
    ) -> Result<Self, SessionError> {
        let deadline = |seconds| {
            received_ms
                .checked_add(u64::from(seconds) * 1000)
                .ok_or(SessionError::Limit)
        };
        let activates = deadline(delay_s)?;
        let expires = (lifetime_s != 0)
            .then(|| deadline(lifetime_s))
            .transpose()?;
        if expires.is_some_and(|end| end <= activates) {
            return Err(SessionError::Key);
        }
        Ok(Self {
            key: Some(key),
            activates,
            expires,
        })
    }
    /// Return the key from the activation instant up to, but excluding, expiration.
    pub fn key_at(&self, now_ms: u64) -> Option<&K> {
        if now_ms < self.activates || self.expires.is_some_and(|end| now_ms >= end) {
            return None;
        }
        self.key.as_ref()
    }
    /// Drop the held key, including a key still awaiting activation.
    pub fn revoke(&mut self) {
        self.key = None;
    }
}

struct Schedule<K> {
    first: ScheduledTrafficKey<K>,
    next: Option<ScheduledTrafficKey<K>>,
}

/// Caller-owned group membership and key schedules with fixed capacity.
/// Supply authenticated updates and one monotonic clock. Use a key type
/// that erases its secret on drop if the deployment requires erasure.
pub struct GroupKeyProvider<G, K, const N: usize> {
    floors: [(G, u64); N],
    schedules: [Option<Schedule<K>>; N],
}

impl<G: Eq, K, const N: usize> GroupKeyProvider<G, K, N> {
    /// Start without keys using configured group identities and trusted revision
    /// floors. After restart, restore the floors before requesting fresh grants.
    /// # Errors
    /// Rejects duplicate group identities.
    pub fn new(floors: [(G, u64); N]) -> Result<Self, SessionError> {
        for (i, (group, _)) in floors.iter().enumerate() {
            if floors[..i].iter().any(|(other, _)| group == other) {
                return Err(SessionError::Key);
            }
        }
        Ok(Self {
            floors,
            schedules: [const { None }; N],
        })
    }

    /// Replace the group's complete schedule. The later key supersedes the
    /// first from activation onwards, including after the later key expires.
    /// # Errors
    /// Unknown group, stale revision, withdrawn key or invalid activation order.
    pub fn install(
        &mut self,
        group: &G,
        revision: u64,
        first: ScheduledTrafficKey<K>,
        next: Option<ScheduledTrafficKey<K>>,
    ) -> Result<(), SessionError> {
        if first.key.is_none()
            || next
                .as_ref()
                .is_some_and(|k| k.key.is_none() || k.activates <= first.activates)
        {
            return Err(SessionError::Key);
        }
        self.update(group, revision, Some(Schedule { first, next }))
    }

    /// Drop both keys and advance the group's revision floor.
    /// # Errors
    /// Unknown group or a revision that does not advance its floor.
    pub fn withdraw(&mut self, group: &G, revision: u64) -> Result<(), SessionError> {
        self.update(group, revision, None)
    }

    /// Withdraw active and scheduled keys together for an authenticated batch.
    /// Uses one stack index per requested group. Persist the resulting floors
    /// together before relying on the withdrawal across restarts.
    ///
    /// # Errors
    /// Empty, oversized, duplicate, unknown or stale entries reject the entire
    /// batch without changing any floor or schedule.
    pub fn withdraw_batch<const M: usize>(
        &mut self,
        updates: &[(&G, u64); M],
    ) -> Result<(), SessionError> {
        if M == 0 || M > N {
            return Err(SessionError::Key);
        }
        let mut indices = [0; M];
        for (n, &(group, revision)) in updates.iter().enumerate() {
            let i = self
                .floors
                .iter()
                .position(|(id, _)| id == group)
                .ok_or(SessionError::Key)?;
            if revision <= self.floors[i].1 || indices[..n].contains(&i) {
                return Err(SessionError::Key);
            }
            indices[n] = i;
        }
        for (i, &(_, revision)) in indices.into_iter().zip(updates) {
            self.floors[i].1 = revision;
            self.schedules[i] = None;
        }
        Ok(())
    }

    fn update(
        &mut self,
        group: &G,
        revision: u64,
        schedule: Option<Schedule<K>>,
    ) -> Result<(), SessionError> {
        let i = self
            .floors
            .iter()
            .position(|(id, _)| id == group)
            .ok_or(SessionError::Key)?;
        if revision <= self.floors[i].1 {
            return Err(SessionError::Key);
        }
        self.floors[i].1 = revision;
        self.schedules[i] = schedule;
        Ok(())
    }

    /// Look up the designated key at a monotonic millisecond timestamp.
    pub fn key_at(&self, group: &G, now_ms: u64) -> Option<&K> {
        let i = self.floors.iter().position(|(id, _)| id == group)?;
        let schedule = self.schedules[i].as_ref()?;
        schedule
            .next
            .as_ref()
            .filter(|k| now_ms >= k.activates)
            .unwrap_or(&schedule.first)
            .key_at(now_ms)
    }

    /// Group identities and their floors for application-managed persistence.
    pub fn revisions(&self) -> &[(G, u64); N] {
        &self.floors
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_group_schedules_are_isolated_and_revision_ordered() {
        let key = |value, delay, life| ScheduledTrafficKey::new(value, 0, delay, life).unwrap();
        assert!(GroupKeyProvider::<_, u8, 2>::new([(1, 0), (1, 4)]).is_err());
        let mut keys = GroupKeyProvider::new([(1, 7), (2, 0)]).unwrap();
        keys.install(&1, 8, key(10, 0, 0), Some(key(11, 1, 2)))
            .unwrap();
        keys.install(&2, 1, key(20, 0, 0), None).unwrap();
        assert!(
            keys.install(&1, 9, key(12, 1, 0), Some(key(13, 1, 0)))
                .is_err()
        );
        assert!(keys.withdraw(&1, 8).is_err());
        assert!(keys.install(&3, 10, key(14, 0, 0), None).is_err());
        assert_eq!(keys.key_at(&1, 999), Some(&10));
        assert_eq!(keys.key_at(&1, 1000), Some(&11));
        assert_eq!(keys.key_at(&1, 2000), None);
        keys.withdraw(&1, 9).unwrap();
        assert!(keys.install(&1, 8, key(10, 0, 0), None).is_err());
        assert_eq!(keys.key_at(&2, 2000), Some(&20));
        let mut restored = GroupKeyProvider::new(*keys.revisions()).unwrap();
        assert!(restored.install(&1, 9, key(10, 0, 0), None).is_err());
        assert_eq!(restored.key_at(&2, 2000), None);
        restored.install(&1, 10, key(15, 0, 0), None).unwrap();
        assert_eq!(restored.key_at(&1, 2000), Some(&15));
    }
    #[test]
    fn activation_expiration_and_withdrawal_boundaries() {
        let mut key = ScheduledTrafficKey::new(1, 15, 2, 5).unwrap();
        assert_eq!(key.key_at(2014), None);
        assert_eq!(key.key_at(2015), Some(&1));
        assert_eq!(key.key_at(5014), Some(&1));
        assert_eq!(key.key_at(5015), None);
        key.revoke();
        assert_eq!(key.key_at(2015), None);
        let mut pending = ScheduledTrafficKey::new(2, 0, 1, 0).unwrap();
        assert_eq!(pending.key_at(u64::MAX), Some(&2));
        pending.revoke();
        assert_eq!(pending.key_at(1000), None);
        assert!(ScheduledTrafficKey::new(1, 0, 2, 2).is_err());
        assert!(ScheduledTrafficKey::new(1, u64::MAX, 1, 0).is_err());
    }
}
