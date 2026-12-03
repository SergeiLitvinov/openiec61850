//! One preparation/commit engine for individual and cross-control configuration transactions.
use super::{
    A, BorrowedData, CallerMmsLcbAccessPolicy, CallerMmsLcbService, Configuration, Error, Text,
    metadata, resolve,
};
use crate::server::log_control::service::{CallerMmsLogCommand, command_value};

impl<P: CallerMmsLcbAccessPolicy> CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P> {
    pub(in super::super) fn prepare_configuration<'d>(
        &self,
        members: impl IntoIterator<Item = Result<(A, BorrowedData<'d>), Error>>,
    ) -> Result<Configuration, Error> {
        let mut control = self.control.clone();
        let mut data_set = Text::new(self.binding.data_set.as_bytes())?;
        let mut log_reference = Text::new(self.binding.log_reference.as_bytes())?;
        let mut edited = false;
        let mut configuration = false;
        for member in members {
            let (attribute, value) = member?;
            if matches!(attribute, A::DataSet | A::LogReference) {
                self.destinations.ok_or(Error::Scalar)?;
                // Same-value edits are configuration too: active writes cannot evade the lease.
                control
                    .rebind_members(self.context.now, control.members())
                    .map_err(Error::Control)?;
                let BorrowedData::VisibleString(bytes) = value else {
                    return Err(Error::Scalar);
                };
                let text = Text::new(bytes)?;
                if attribute == A::DataSet {
                    data_set = text;
                } else {
                    log_reference = text;
                }
                edited = true;
                configuration = true;
            } else {
                let command = command_value(attribute, value)?;
                if edited && matches!(command, CallerMmsLogCommand::Enable(true)) {
                    let destinations = self.destinations.ok_or(Error::Binding)?;
                    let destination =
                        &destinations[resolve(destinations, &data_set, &log_reference)?];
                    control
                        .rebind_members(self.context.now, destination.members)
                        .map_err(Error::Control)?;
                    edited = false;
                }
                configuration |= !matches!(command, CallerMmsLogCommand::Enable(_));
                control
                    .configure_batch(self.context.now, &[command], 1)
                    .map_err(Error::Control)?;
            }
        }
        let selected = if let Some(destinations) = self.destinations {
            self.selected_destination.as_deref().ok_or(Error::Binding)?;
            let selected = resolve(destinations, &data_set, &log_reference)?;
            let destination = &destinations[selected];
            if edited {
                control
                    .rebind_members(self.context.now, destination.members)
                    .map_err(Error::Control)?;
            }
            destination.binding(self.binding)?;
            metadata::validate_history(destination.metadata, destination.journal)?;
            Some(selected)
        } else {
            None
        };
        Ok(Configuration {
            control,
            selected,
            needs_lease: configuration,
        })
    }

    /// Preparation proves every reference/profile and selection slot before policy admission.
    /// No callbacks or fallible work can occur between commits to different original owners.
    pub(in super::super) fn commit_configuration(&mut self, candidate: Configuration) {
        if let Some(selected) = candidate.selected {
            let destination = &self.destinations.expect("prepared destination catalog")[selected];
            self.binding = destination
                .binding(self.binding)
                .expect("prepared owned text");
            self.journal = super::super::Journal::Read(destination.journal);
            self.metadata = destination.metadata;
            *self
                .selected_destination
                .as_deref_mut()
                .expect("prepared selection slot") = selected;
        }
        *self.control = candidate.control;
        self.trigger = [self.control.triggers().wire_byte()];
    }
}
