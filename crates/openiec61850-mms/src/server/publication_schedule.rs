//! Fair arbitration across original log and report producers; no alternate publication engine.
pub(super) mod cursor;
mod work;
use super::{
    CallerMmsLogControl, CallerMmsLogControlError, CallerMmsReportAssociation,
    CallerMmsReportRuntime, CallerMmsReportRuntimeError,
};
pub use work::*;

/// Read-only original producer; connected reports carry their exact association/generation.
#[derive(Clone, Copy)]
pub enum CallerMmsPublicationSource<'source, 'slots, 'name, 'memory> {
    /// Original periodic log producer; local process authorization is external.
    Log(&'source CallerMmsLogControl),
    /// Original persistent local BR capture; no remote owner is manufactured.
    BufferedHistory(&'source CallerMmsReportRuntime<'slots, 'name, 'memory>),
    /// Original report producer; ownership is checked even when idle/disabled.
    Report {
        /// Bound owner, with no reconnect inference.
        association: CallerMmsReportAssociation,
        /// Original clock and copied change window.
        runtime: &'source CallerMmsReportRuntime<'slots, 'name, 'memory>,
    },
}
/// Mutable original owners. Safe borrowing prevents duplicate simultaneous producer owners.
pub enum CallerMmsPublicationTarget<'work, 'slots, 'name, 'memory> {
    /// Original periodic log producer.
    Log(&'work mut CallerMmsLogControl),
    /// Original persistent local BR capture, requiring explicit buffering.
    BufferedHistory(&'work mut CallerMmsReportRuntime<'slots, 'name, 'memory>),
    /// Original report producer and exact owner.
    Report {
        /// Bound owner/generation.
        association: CallerMmsReportAssociation,
        /// Original report runtime.
        runtime: &'work mut CallerMmsReportRuntime<'slots, 'name, 'memory>,
    },
}
impl<'slots, 'name, 'memory> CallerMmsPublicationTarget<'_, 'slots, 'name, 'memory> {
    /// Read-only view for preflight and wake inspection; retains the same owner identity.
    pub fn source(&self) -> CallerMmsPublicationSource<'_, 'slots, 'name, 'memory> {
        match self {
            Self::Log(control) => CallerMmsPublicationSource::Log(control),
            Self::BufferedHistory(runtime) => CallerMmsPublicationSource::BufferedHistory(runtime),
            Self::Report {
                association,
                runtime,
            } => CallerMmsPublicationSource::Report {
                association: *association,
                runtime,
            },
        }
    }
}
/// Original validation failure, carrying its stable input position.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsPublicationScheduleError {
    /// Zero/excess configured bound, or too many producers.
    Configuration,
    /// Time predates a successful scheduler observation.
    Clock,
    /// Original log clock refusal, before fairness changes.
    Log {
        /// Stable producer position.
        index: usize,
        /// Original failure.
        error: CallerMmsLogControlError,
    },
    /// Original owner/clock/buffer refusal or selected report preparation error.
    Report {
        /// Stable producer position.
        index: usize,
        /// Original failure.
        error: CallerMmsReportRuntimeError,
    },
}
impl core::fmt::Display for CallerMmsPublicationScheduleError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configuration => f.write_str("invalid publication scheduling group"),
            Self::Clock => f.write_str("publication scheduler clock regression"),
            Self::Log { index, error } => write!(f, "log producer {index}: {error}"),
            Self::Report { index, error } => write!(f, "report producer {index}: {error}"),
        }
    }
}
impl core::error::Error for CallerMmsPublicationScheduleError {}
enum SourceError {
    Log(CallerMmsLogControlError),
    Report(CallerMmsReportRuntimeError),
}
fn error(error: cursor::Error<SourceError>) -> CallerMmsPublicationScheduleError {
    match error {
        cursor::Error::Configuration => CallerMmsPublicationScheduleError::Configuration,
        cursor::Error::Clock => CallerMmsPublicationScheduleError::Clock,
        cursor::Error::Source {
            index,
            error: SourceError::Log(error),
        } => CallerMmsPublicationScheduleError::Log { index, error },
        cursor::Error::Source {
            index,
            error: SourceError::Report(error),
        } => CallerMmsPublicationScheduleError::Report { index, error },
    }
}
impl CallerMmsPublicationSource<'_, '_, '_, '_> {
    fn ready(self, now: Option<u64>) -> Result<Option<u64>, SourceError> {
        match self {
            Self::Log(control) => {
                if let Some(now) = now {
                    control.validate_time(now).map_err(SourceError::Log)?;
                }
                Ok(control.integrity_at())
            }
            Self::BufferedHistory(runtime) => {
                if let Some(now) = now {
                    runtime
                        .validate_buffered_poll(now)
                        .map_err(SourceError::Report)?;
                } else if !runtime.clock().is_buffering() {
                    return Err(SourceError::Report(CallerMmsReportRuntimeError::Report(
                        super::CallerMmsReportSampleError::Disabled,
                    )));
                }
                Ok(runtime.wake_at())
            }
            Self::Report {
                association,
                runtime,
            } => {
                if let Some(now) = now {
                    runtime
                        .validate_poll(association, now)
                        .map_err(SourceError::Report)?;
                } else if runtime.owner() != Some(association) {
                    return Err(SourceError::Report(CallerMmsReportRuntimeError::Owner));
                }
                Ok(runtime.wake_at())
            }
        }
    }
}
/// Bounded round-robin arbitration across logs and report destinations. No original pointers,
/// payloads or engineering identities are retained; keep input positions stable while live.
#[derive(Clone, Debug)]
pub struct CallerMmsPublicationScheduler {
    cursor: cursor::Cursor,
}
/// Read-only native selection gate. Commit only after publishing the selected original work or
/// an idle result. Dropping preserves due work but yields fairness to the next producer.
pub struct CallerMmsPreparedPublicationSelection<'a> {
    turn: cursor::Turn<'a>,
}
impl CallerMmsPreparedPublicationSelection<'_> {
    /// Stable producer position, or None for idle.
    pub fn index(&self) -> Option<usize> {
        self.turn.index()
    }
    /// Successful observation; original source publication remains the caller's responsibility.
    pub fn commit(self) {
        self.turn.commit();
    }
}
impl CallerMmsPublicationScheduler {
    /// Bound one selection to 1..=64 original producers; no allocation or I/O.
    /// # Errors
    /// Zero or a bound above 64.
    pub fn new(maximum: usize) -> Result<Self, CallerMmsPublicationScheduleError> {
        Ok(Self {
            cursor: cursor::Cursor::new(maximum)
                .ok_or(CallerMmsPublicationScheduleError::Configuration)?,
        })
    }
    /// Earliest pending log, BufTm, integrity or GI deadline. Connected reports require their
    /// exact owner; local BR history sources require persistent buffering.
    /// # Errors
    /// Producer bound exceeded or mismatched report owner/generation.
    pub fn wake_at<'source, 'slots: 'source, 'name: 'slots, 'memory: 'slots>(
        &self,
        sources: impl IntoIterator<Item = CallerMmsPublicationSource<'source, 'slots, 'name, 'memory>>,
    ) -> Result<Option<u64>, CallerMmsPublicationScheduleError> {
        self.cursor
            .wake_at(sources.into_iter().map(|source| source.ready(None)))
            .map_err(error)
    }
    /// Preflight every original owner/clock/buffer before selecting at most one due producer.
    /// The selected turn advances fairness even when publication is refused/dropped; causes,
    /// sequence, history and windows remain commit-gated by the original engines. No source time
    /// is observed here. Report preparation can subsequently observe its valid time, as usual.
    /// # Errors
    /// Bounds, scheduler time, or any original owner/control/buffer preflight refusal.
    pub fn prepare_selection<'source, 'slots: 'source, 'name: 'slots, 'memory: 'slots>(
        &mut self,
        now: u64,
        sources: impl IntoIterator<Item = CallerMmsPublicationSource<'source, 'slots, 'name, 'memory>>,
    ) -> Result<CallerMmsPreparedPublicationSelection<'_>, CallerMmsPublicationScheduleError> {
        let turn = self
            .cursor
            .prepare(
                now,
                sources.into_iter().map(|source| source.ready(Some(now))),
            )
            .map_err(error)?;
        Ok(CallerMmsPreparedPublicationSelection { turn })
    }
}
