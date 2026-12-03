//! Complete fresh journal table; original stores retain all record memory.
use super::{
    CallerJournalRecordSlot, CallerJournalStore, CallerJournalStoreLimits, CallerMmsJournalSeed,
    CallerMmsProducerStartupError,
};

/// Failed fresh startup recovers all original slot tables unchanged and in source order.
#[derive(Debug)]
pub struct CallerMmsJournalsStartupFailure<'slots, 'memory, const N: usize> {
    /// Source journal position that refused admission.
    pub index: usize,
    /// Original configuration or store refusal.
    pub error: CallerMmsProducerStartupError,
    /// Original slot tables; neither bytes nor record metadata have changed.
    pub slots: [&'slots mut [CallerJournalRecordSlot<'memory>]; N],
}

/// Construct a complete fresh journal table without heap or partial publication.
/// Exact duplicate names, nonempty records and every original store/source quota are
/// checked before constructing the returned table. Each journal has independent explicit
/// limits. This does not restore history, enable producers or install access policy.
/// # Errors
/// Original source/store refusal with every original slot table available for retry.
/// # Panics
/// Only if unchanged caller slots contradict successful preflight.
#[allow(
    clippy::result_large_err,
    reason = "Recover all caller slot tables without allocation"
)]
pub fn install_caller_journals<'name, 'slots, 'memory, const N: usize>(
    seeds: &[CallerMmsJournalSeed<'name>; N],
    mut slots: [&'slots mut [CallerJournalRecordSlot<'memory>]; N],
    limits: [CallerJournalStoreLimits; N],
) -> Result<
    [CallerJournalStore<'name, 'slots, 'memory>; N],
    CallerMmsJournalsStartupFailure<'slots, 'memory, N>,
> {
    let preflight = (|| {
        for (index, seed) in seeds.iter().enumerate() {
            if seeds[..index].iter().any(|s| s.name == seed.name) {
                return Err((index, CallerMmsProducerStartupError::Configuration));
            }
            seed.install(&mut *slots[index], limits[index])
                .map_err(|e| (index, e))?;
        }
        Ok(())
    })();
    if let Err((index, error)) = preflight {
        return Err(CallerMmsJournalsStartupFailure {
            index,
            error,
            slots,
        });
    }
    let mut tables = slots.into_iter();
    Ok(core::array::from_fn(|index| {
        seeds[index]
            .install(
                tables.next().expect("exact slot table cardinality"),
                limits[index],
            )
            .expect("unchanged slots passed complete preflight")
    }))
}
