//! Owned engineering may outlive a scoped immutable borrow of the actual journal.
use super::{
    CallerMmsLcbBinding, CallerMmsLcbDestination, CallerMmsLcbMetadata, Error, Text, metadata,
    validate_log_reference,
};
use crate::journal::CallerJournalStore;

/// Fixed caller-owned engineering text and producer member bound, without borrowed history.
/// Resolve it against the actual original journal for each protected service lifetime.
#[derive(Clone)]
pub struct CallerMmsLcbDestinationConfig {
    data_set: Text,
    log_reference: Text,
    members: usize,
    profile: Option<CallerMmsLcbMetadata>,
}
impl CallerMmsLcbDestinationConfig {
    /// Copy printable references and validate the optional declared schema. No journal is
    /// borrowed yet; `resolve` checks exact original store identity and retained history.
    /// # Errors
    /// Empty/overlong/non-printable references, missing domain/item or invalid schema.
    pub fn new(
        data_set: &str,
        log_reference: &str,
        members: usize,
        profile: Option<CallerMmsLcbMetadata>,
    ) -> Result<Self, Error> {
        let (domain, item) = log_reference.split_once('/').ok_or(Error::Binding)?;
        if domain.is_empty() || item.is_empty() {
            return Err(Error::Binding);
        }
        if let Some(profile) = profile {
            profile.types()?;
        }
        Ok(Self {
            data_set: Text::new(data_set.as_bytes())?,
            log_reference: Text::new(log_reference.as_bytes())?,
            members,
            profile,
        })
    }
    /// Exact bound used by the producer projection associated with this catalog entry.
    pub const fn members(&self) -> usize {
        self.members
    }
    /// Explicit schema, independent of the most recent retained record.
    pub const fn profile(&self) -> Option<CallerMmsLcbMetadata> {
        self.profile
    }
    /// Exact owned DatSet/LogRef texts, independent of a journal borrow or control identity.
    /// # Errors
    /// Internal text validation failure; constructed values contain printable ASCII.
    pub fn references(&self) -> Result<(&str, &str), Error> {
        Ok((self.data_set.string()?, self.log_reference.string()?))
    }
    /// Bind this engineering to the original journal for a scoped service operation.
    /// # Errors
    /// Journal name or retained history does not match this engineering/profile.
    pub fn resolve<'a, 'n, 's, 'm>(
        &self,
        journal: &'a CallerJournalStore<'n, 's, 'm>,
    ) -> Result<CallerMmsLcbDestination<'a, 'n, 's, 'm>, Error> {
        validate_log_reference(journal, self.log_reference.string()?)?;
        metadata::validate_history(self.profile, journal)?;
        Ok(CallerMmsLcbDestination {
            data_set: self.data_set.clone(),
            log_reference: self.log_reference.clone(),
            journal,
            members: self.members,
            metadata: self.profile,
        })
    }
    /// Use owned references with the supplied control identity; no request text is retained.
    /// # Errors
    /// Internal text validation failure; constructed configurations contain printable ASCII.
    pub fn binding<'a>(
        &'a self,
        identity: CallerMmsLcbBinding<'a>,
    ) -> Result<CallerMmsLcbBinding<'a>, Error> {
        Ok(CallerMmsLcbBinding {
            data_set: self.data_set.string()?,
            log_reference: self.log_reference.string()?,
            ..identity
        })
    }
}
