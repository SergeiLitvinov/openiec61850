//! Dense source positions qualify a new anchor without requiring consumed records to persist.
use super::{
    ByteStream, IedClient, LogHistoryAssessment, LogHistoryObservation, LogHistoryProfile,
    LogHistoryReason, LogHistoryStatus, LogQueryCheckpoint, OwnedLogHistoryAnchor, result,
    unverifiable,
};

pub(super) fn validate<S: ByteStream>(
    old: &OwnedLogHistoryAnchor,
    checkpoint: &LogQueryCheckpoint,
    observation: &LogHistoryObservation,
    client: &IedClient<S>,
    now_ms: u64,
    maximum_age_ms: u64,
) -> Result<(), LogHistoryAssessment> {
    if old.observation.profile != LogHistoryProfile::AppendOnlyDenseRetainedAnchor
        || observation.profile != LogHistoryProfile::AppendOnlyDenseRetainedAnchor
    {
        return Err(result(
            LogHistoryStatus::Unsupported,
            LogHistoryReason::ProfileUnsupported,
        ));
    }
    // The new checkpoint comes from the same traversal on its current association, with
    // original query/count/lower bound restored across handoffs. No selector is reconstructed.
    checkpoint.check_history_observation(client, Some(observation), now_ms, maximum_age_ms)?;
    if checkpoint.journal() != old.checkpoint.journal()
        || checkpoint.start() != old.checkpoint.start()
        || checkpoint.stop() != old.checkpoint.stop()
        || checkpoint.filters() != old.checkpoint.filters()
        || checkpoint.initial_after() != old.checkpoint.initial_after()
    {
        return Err(unverifiable(LogHistoryReason::ContextChanged));
    }
    let delta = checkpoint
        .recovery()
        .accepted_entries
        .checked_sub(old.checkpoint.recovery().accepted_entries)
        .ok_or_else(|| unverifiable(LogHistoryReason::PositionMismatch))?;
    old.observation.borrowed().validate_advance(
        observation.borrowed(),
        delta,
        now_ms,
        maximum_age_ms,
    )
}
