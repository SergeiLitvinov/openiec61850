//! Validate original/final engineering and history before touching any live definition/control.
use super::{
    CallerMmsLcbReconfiguration, CallerMmsLcbReconfigurationError as Error,
    CallerMmsLcbReconfigurationSlot, CallerNamedListBindingError, CallerNamedListPreparedBatch,
    Pending,
};

pub(super) fn prepare(
    definitions: &CallerNamedListPreparedBatch<'_, '_, '_, '_, '_, '_>,
    now: u64,
    controls: &[CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
    maximum: usize,
    candidates: &mut [CallerMmsLcbReconfigurationSlot],
) -> Result<(), Error> {
    for (index, target) in controls.iter().enumerate() {
        if target.control.enabled() {
            return Err(Error::Control {
                index,
                error: super::CallerMmsLogControlError::Configuration,
            });
        }
        let original = definitions
            .bind_original(*target.identity, target.association)
            .map_err(|error| Error::Binding { index, error })?;
        target
            .destination
            .resolve(target.original_journal)
            .map_err(|error| Error::Destination { index, error })?;
        let (reference, _) = target
            .destination
            .references()
            .map_err(|error| Error::Destination { index, error })?;
        original
            .validate_mapped_reference(reference, target.destination.members())
            .map_err(|error| Error::Binding { index, error })?;
        original
            .validate_mapped_reference(reference, target.control.members())
            .map_err(|error| Error::Binding { index, error })?;
        let identity = match target.definition_update {
            Some(update) => definitions.identity_at(update)?.ok_or(Error::Binding {
                index,
                error: CallerNamedListBindingError::Stale,
            })?,
            None => *target.identity,
        };
        let final_set = definitions.bind_final(identity, target.association)?;
        target
            .proposed
            .resolve(target.journal)
            .map_err(|error| Error::Destination { index, error })?;
        let (reference, _) = target
            .proposed
            .references()
            .map_err(|error| Error::Destination { index, error })?;
        final_set
            .validate_mapped_reference(reference, target.proposed.members())
            .map_err(|error| Error::Binding { index, error })?;
        let mut control = target.control.clone();
        control
            .rebind_members(now, target.proposed.members())
            .map_err(|error| Error::Control { index, error })?;
        if !target.commands.is_empty() {
            control
                .configure_batch(now, target.commands, maximum)
                .map_err(|error| Error::Control { index, error })?;
        }
        candidates[index].pending = Some(Pending {
            control,
            destination: target.proposed.clone(),
            identity,
        });
    }
    validate_journals(controls)
}
fn pair(
    a: (
        &super::CallerMmsLcbDestinationConfig,
        &super::CallerJournalStore<'_, '_, '_>,
    ),
    b: (
        &super::CallerMmsLcbDestinationConfig,
        &super::CallerJournalStore<'_, '_, '_>,
    ),
    shared_profile: bool,
) -> Result<(), Error> {
    let owner = core::ptr::eq(
        core::ptr::from_ref(a.1).cast::<()>(),
        core::ptr::from_ref(b.1).cast::<()>(),
    );
    if (a.1.name() == b.1.name()) != owner
        || (owner && shared_profile && a.0.profile() != b.0.profile())
    {
        return Err(Error::JournalAlias);
    }
    Ok(())
}
fn validate_journals(
    controls: &[CallerMmsLcbReconfiguration<'_, '_, '_, '_, '_>],
) -> Result<(), Error> {
    for (index, target) in controls.iter().enumerate() {
        let old = (&*target.destination, target.original_journal);
        let new = (target.proposed, target.journal);
        pair(old, new, false)?;
        for previous in &controls[..index] {
            let prior_old = (&*previous.destination, previous.original_journal);
            let prior_new = (previous.proposed, previous.journal);
            pair(old, prior_old, true)?;
            pair(new, prior_new, true)?;
            pair(old, prior_new, false)?;
            pair(new, prior_old, false)?;
        }
    }
    Ok(())
}
