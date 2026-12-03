//! Resolve a complete fresh LCB table against original journal identities.
use super::{
    CallerJournalStore, CallerMmsInstalledLog, CallerMmsLogSeed, CallerMmsModel,
    CallerMmsProducerStartupError, CallerMmsProducerStartupLimits, CallerNamedListRegistry,
    ObjectName,
};

/// Refused source endpoint; original model, registry and journals remain unchanged.
#[derive(Debug)]
pub struct CallerMmsLogsStartupError {
    /// Original source LCB position.
    pub index: usize,
    /// Original installer refusal or ambiguous/missing identity.
    pub error: CallerMmsProducerStartupError,
}
impl core::fmt::Display for CallerMmsLogsStartupError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller log startup at {}: {}", self.index, self.error)
    }
}
impl core::error::Error for CallerMmsLogsStartupError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Install all fresh LCBs, resolving exact domain/journal names rather than table positions.
/// Every original single-LCB validation runs before the completed table is returned. Missing
/// or ambiguous matching journals and duplicate LCB identities fail closed. Unrelated journals
/// are not selected. Multiple distinct LCBs may share one journal. No journal bytes, model,
/// registry, clocks, deadlines or policies are mutated, including on a late refusal.
/// # Errors
/// Original source/schema/journal/permission refusal or duplicate/missing identities.
/// # Panics
/// Only if private staging contradicts the complete seed array cardinality.
pub fn install_caller_logs<'a, const N: usize>(
    seeds: &[CallerMmsLogSeed<'a>; N],
    model: &CallerMmsModel<'_, '_, '_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    journals: &[CallerJournalStore<'_, '_, '_>],
    limits: CallerMmsProducerStartupLimits,
) -> Result<[CallerMmsInstalledLog<'a>; N], CallerMmsLogsStartupError> {
    let mut installed = core::array::from_fn::<_, N, _>(|_| None);
    for (index, seed) in seeds.iter().enumerate() {
        let result = (|| {
            let binding = seed.binding;
            if seeds[..index].iter().any(|previous| {
                previous.binding.domain == binding.domain
                    && previous.binding.logical_node == binding.logical_node
                    && previous.binding.name == binding.name
            }) {
                return Err(CallerMmsProducerStartupError::Configuration);
            }
            let (domain, item) = binding
                .log_reference
                .split_once('/')
                .ok_or(CallerMmsProducerStartupError::Configuration)?;
            let name = ObjectName::DomainSpecific {
                domain_id: domain.as_bytes(),
                item_id: item.as_bytes(),
            };
            let mut matching = journals.iter().filter(|journal| journal.name() == name);
            let journal = matching
                .next()
                .ok_or(CallerMmsProducerStartupError::Configuration)?;
            if matching.next().is_some() {
                return Err(CallerMmsProducerStartupError::Configuration);
            }
            seed.install(model, lists, journal, limits)
        })();
        installed[index] =
            Some(result.map_err(|error| CallerMmsLogsStartupError { index, error })?);
    }
    Ok(installed.map(|log| log.expect("complete installed table")))
}
