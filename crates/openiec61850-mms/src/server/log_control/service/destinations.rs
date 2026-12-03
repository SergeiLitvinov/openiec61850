//! Opt-in wire configuration resolved against caller-owned engineering, never request pointers.
use super::{
    BorrowedData, BorrowedWriteRequest, CallerMmsLcbAccessPolicy, CallerMmsLcbAttribute as A,
    CallerMmsLcbBinding, CallerMmsLcbMetadata, CallerMmsLcbService,
    CallerMmsLcbServiceError as Error, CallerMmsLogControl, metadata, validate_endpoint,
    validate_log_reference, variable_access,
};
use crate::{journal::CallerJournalStore, server::CallerNamedList};
mod configuration;
mod transaction;
pub use configuration::CallerMmsLcbDestinationConfig;

pub(super) struct Configuration {
    pub(super) control: CallerMmsLogControl,
    pub(super) selected: Option<usize>,
    pub(super) needs_lease: bool,
}

#[derive(Clone)]
struct Text {
    bytes: [u8; 129],
    length: u8,
}
impl Text {
    fn new(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || value.len() > 129 || !value.iter().all(|b| (0x20..=0x7e).contains(b))
        {
            return Err(Error::Binding);
        }
        let mut text = Self {
            bytes: [0; 129],
            length: u8::try_from(value.len()).map_err(|_| Error::Binding)?,
        };
        text.bytes[..value.len()].copy_from_slice(value);
        Ok(text)
    }
    fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.length)]
    }
    fn string(&self) -> Result<&str, Error> {
        core::str::from_utf8(self.bytes()).map_err(|_| Error::Binding)
    }
}

/// One fully resolved allowed DatSet/LogRef pair. Text is copied into this caller-owned value;
/// journal history remains in its original store. The entry's position identifies the producer's
/// corresponding engineering projection, which must use exactly `members` data-set members.
/// No allocation, new journal engine or request references are retained.
pub struct CallerMmsLcbDestination<'a, 'name, 'slots, 'memory> {
    data_set: Text,
    log_reference: Text,
    journal: &'a CallerJournalStore<'name, 'slots, 'memory>,
    members: usize,
    metadata: Option<CallerMmsLcbMetadata>,
}
impl<'a, 'n, 's, 'm> CallerMmsLcbDestination<'a, 'n, 's, 'm> {
    /// Copy engineering text and resolve its exact original journal and history profile.
    /// Construction does not touch control clocks or history. Dataset resolution is the caller's
    /// engineering contract: pair this entry with its real producer projection, not just a label.
    /// # Errors
    /// Empty/overlong/non-printable reference, mismatched journal name or incompatible history.
    pub fn new(
        data_set: &str,
        log_reference: &str,
        journal: &'a CallerJournalStore<'n, 's, 'm>,
        members: usize,
        profile: Option<CallerMmsLcbMetadata>,
    ) -> Result<Self, Error> {
        CallerMmsLcbDestinationConfig::new(data_set, log_reference, members, profile)?
            .resolve(journal)
    }
    /// Explicit schema for this original history, independent of the most recent record.
    pub const fn profile(&self) -> Option<CallerMmsLcbMetadata> {
        self.metadata
    }
    /// Use this entry's owned texts while preserving the control's domain/LN/name identity.
    /// # Errors
    /// Internal text validation failure; constructed entries contain printable ASCII.
    pub fn binding<'b>(
        &'b self,
        identity: CallerMmsLcbBinding<'b>,
    ) -> Result<CallerMmsLcbBinding<'b>, Error> {
        Ok(CallerMmsLcbBinding {
            data_set: self.data_set.string()?,
            log_reference: self.log_reference.string()?,
            ..identity
        })
    }
}

impl<'a, 'n, 's, 'm, 'b, P: CallerMmsLcbAccessPolicy>
    CallerMmsLcbService<'a, 'n, 's, 'm, 'b, '_, P>
{
    /// Opt into atomic scalar/named/component DatSet/LogRef Write for this single endpoint.
    /// Every pair must resolve to one catalog entry; intermediate pairs in the same disabled
    /// batch may be unresolved, but enabling and the final state must resolve. Each text edit
    /// requires a disabled candidate and the external configuration lease. A successful reply
    /// publishes `selected` together with the original control, binding, journal view and schema.
    /// After dropping the service, route the actual producer through that selected entry before
    /// producing again. Immutable journal borrows prevent concurrent mutable history use here.
    /// Grouped writes use the same transaction engine; administrative rebind cannot bypass it.
    /// # Errors
    /// Empty/duplicate catalog, invalid history or initial selection inconsistent with this
    /// control's exact binding, original journal, member bound or metadata. Refusal changes nothing.
    pub fn with_destinations(
        mut self,
        destinations: &'b [CallerMmsLcbDestination<'a, 'n, 's, 'm>],
        selected: &'a mut usize,
    ) -> Result<Self, Error> {
        if destinations.len() > self.limits.services.variables.max_items {
            return Err(Error::Binding);
        }
        let current = destinations.get(*selected).ok_or(Error::Binding)?;
        for (i, destination) in destinations.iter().enumerate() {
            validate_endpoint(
                self.control,
                destination.journal,
                destination.binding(self.binding)?,
            )?;
            metadata::validate_history(destination.metadata, destination.journal)?;
            if destinations[..i].iter().any(|other| {
                other.data_set.bytes() == destination.data_set.bytes()
                    && other.log_reference.bytes() == destination.log_reference.bytes()
            }) {
                return Err(Error::Binding);
            }
        }
        if current.data_set.bytes() != self.binding.data_set.as_bytes()
            || current.log_reference.bytes() != self.binding.log_reference.as_bytes()
            || !core::ptr::eq(current.journal, &raw const *self.journal)
            || current.members != self.control.members()
            || current.metadata != self.metadata
            || self.destinations.is_some()
        {
            return Err(Error::Binding);
        }
        self.binding = current.binding(self.binding)?;
        self.destinations = Some(destinations);
        self.selected_destination = Some(selected);
        Ok(self)
    }
    /// Committed producer/catalog position; no request, scratch or provisional selection escapes.
    pub fn selected_destination(&self) -> Option<usize> {
        self.selected_destination.as_deref().copied()
    }
    pub(super) fn has_current_destination(&self) -> bool {
        self.selected_destination()
            .and_then(|selected| self.destinations?.get(selected))
            .is_some_and(|destination| {
                destination.data_set.bytes() == self.binding.data_set.as_bytes()
                    && destination.log_reference.bytes() == self.binding.log_reference.as_bytes()
                    && core::ptr::eq(destination.journal, &raw const *self.journal)
                    && destination.members == self.control.members()
                    && destination.metadata == self.metadata
            })
    }
    pub(super) fn write_destinations(
        &mut self,
        id: u32,
        request: BorrowedWriteRequest<'_>,
        list: Option<CallerNamedList<'_>>,
        count: usize,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        let candidate = self.prepare_configuration(
            self.workspace.attributes[..count]
                .iter()
                .copied()
                .zip(request.values.iter())
                .map(Ok),
        )?;
        self.authorize(count, Some(request.values), request.variables, list)?;
        if candidate.needs_lease && !self.policy.authorize_configuration(self.context) {
            return Err(Error::Quiescence);
        }
        self.commit_configuration(candidate);
        variable_access::encode_write_response_into_with_limits(
            id,
            &self.workspace.results[..count],
            self.limits.services.variables,
            output,
        )
        .map_err(Into::into)
    }
}
fn resolve(
    destinations: &[CallerMmsLcbDestination<'_, '_, '_, '_>],
    data_set: &Text,
    log_reference: &Text,
) -> Result<usize, Error> {
    destinations
        .iter()
        .position(|destination| {
            destination.data_set.bytes() == data_set.bytes()
                && destination.log_reference.bytes() == log_reference.bytes()
        })
        .ok_or(Error::Binding)
}
