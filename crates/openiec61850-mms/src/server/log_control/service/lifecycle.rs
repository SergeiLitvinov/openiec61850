//! Explicit administrative binding replacement; connection loss never owns server log history.
use super::{
    CallerMmsLcbAccessPolicy, CallerMmsLcbBinding, CallerMmsLcbMetadata, CallerMmsLcbService,
    CallerMmsLcbServiceError as Error, metadata, validate_endpoint,
};
use crate::journal::CallerJournalStore;

impl<'a, 'n, 's, 'm, 'b, P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbService<'a, 'n, 's, 'm, 'b, '_, P>
{
    /// Atomically replace this disabled endpoint's engineering and journal view under an explicit
    /// configuration lease. Validate new names, exact LogRef, history schema, clock and member
    /// bound before admission. Neither old nor new journal is cleared or migrated. The original
    /// instance counter and triggers/period survive; the next enable arms a fresh deadline.
    /// Caller declarations, named-list membership and producer coordination remain explicit.
    /// No association owns this control: dropping/recreating a service or changing connection
    /// context alone does not disable logging or reset counters/history.
    /// # Errors
    /// Active control, invalid binding/profile/history/time or refused configuration lease.
    pub fn rebind(
        &mut self,
        binding: CallerMmsLcbBinding<'b>,
        journal: &'a CallerJournalStore<'n, 's, 'm>,
        members: usize,
        profile: Option<CallerMmsLcbMetadata>,
    ) -> Result<(), Error> {
        if self.destinations.is_some() {
            return Err(Error::Binding);
        }
        validate_endpoint(self.control, journal, binding)?;
        metadata::validate_history(profile, journal)?;
        let mut candidate = self.control.clone();
        candidate
            .rebind_members(self.context.now, members)
            .map_err(Error::Control)?;
        if !self.policy.authorize_configuration(self.context) {
            return Err(Error::Quiescence);
        }
        *self.control = candidate;
        self.binding = binding;
        self.journal = super::Journal::Read(journal);
        self.metadata = profile;
        Ok(())
    }
}
