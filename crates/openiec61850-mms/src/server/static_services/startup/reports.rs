//! Whole-table publication of fresh report runtimes, with original buffer recovery.
use super::{
    CallerMmsInstalledReport, CallerMmsModel, CallerMmsProducerStartupError,
    CallerMmsProducerStartupLimits, CallerMmsReportChangeBuffer, CallerMmsReportSeed,
    CallerNamedListRegistry,
};

/// A refused report table returns every original buffer in original order.
#[derive(Debug)]
pub struct CallerMmsReportsStartupFailure<'slots, 'name, 'memory, const N: usize> {
    /// Original endpoint position, including duplicate identity refusals.
    pub index: usize,
    /// Original installer error; duplicate identities are configuration errors.
    pub error: CallerMmsProducerStartupError,
    /// Complete unchanged input buffers, including already validated endpoints.
    pub buffers: [CallerMmsReportChangeBuffer<'slots, 'name, 'memory>; N],
}

/// Install a complete fresh report table without heap allocation or partial publication.
/// Calls the original single-stream installer. If any source, schema, buffer or exact RCB
/// identity is refused, all original buffers are returned unchanged for correction/retry.
/// RP and BR with the same textual name are distinct identities. No owner, sequence history,
/// enable, policy, transport or report destination is inferred.
/// # Errors
/// Original installation refusal or duplicate domain/LN/name/class identity.
/// # Panics
/// Only if private staging contradicts the complete input array cardinality.
#[allow(
    clippy::result_large_err,
    reason = "Recover every caller buffer without allocation"
)]
pub fn install_caller_reports<'a, 'slots, 'name, 'memory, const N: usize>(
    seeds: &[CallerMmsReportSeed<'a>; N],
    model: &CallerMmsModel<'_, '_, '_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    buffers: [CallerMmsReportChangeBuffer<'slots, 'name, 'memory>; N],
    limits: CallerMmsProducerStartupLimits,
) -> Result<
    [CallerMmsInstalledReport<'a, 'slots, 'name, 'memory>; N],
    CallerMmsReportsStartupFailure<'slots, 'name, 'memory, N>,
> {
    let mut pending = buffers.map(Some);
    let mut installed: [Option<CallerMmsInstalledReport<'a, 'slots, 'name, 'memory>>; N] =
        core::array::from_fn(|_| None);
    for index in 0..N {
        let seed = &seeds[index];
        let duplicate = seeds[..index].iter().any(|previous| {
            previous.domain == seed.domain
                && previous.logical_node == seed.logical_node
                && previous.name == seed.name
                && previous.class == seed.class
        });
        let error = if duplicate {
            Some(CallerMmsProducerStartupError::Configuration)
        } else {
            match seed.install(
                model,
                lists,
                pending[index].take().expect("unvisited buffer"),
                limits,
            ) {
                Ok(report) => {
                    installed[index] = Some(report);
                    None
                }
                Err(failure) => {
                    pending[index] = Some(failure.buffer);
                    Some(failure.error)
                }
            }
        };
        if let Some(error) = error {
            let buffers = core::array::from_fn(|i| match installed[i].take() {
                Some(report) => report.runtime.into_startup_buffer(),
                None => pending[i].take().expect("complete original buffer table"),
            });
            return Err(CallerMmsReportsStartupFailure {
                index,
                error,
                buffers,
            });
        }
    }
    Ok(installed.map(|report| report.expect("complete installed table")))
}
