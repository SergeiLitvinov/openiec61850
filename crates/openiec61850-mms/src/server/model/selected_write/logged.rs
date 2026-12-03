//! Model and journal publication after complete caller-buffer staging.
use super::{CallerMmsModel, CallerMmsModelError, CallerMmsWriteBuffer, CallerMmsWriteLimits};
use crate::{
    data::BorrowedDataValues,
    journal::CallerJournalStore,
    variable_access::{BorrowedVariables, VariableAccessError},
};

/// Application-selected journal identity/clock and one unique label per Write member.
/// The logged values are complete resulting parent objects, including preserved unselected fields.
/// This is an explicit local snapshot policy, not automatic IEC LogControl trigger behavior.
#[derive(Clone, Copy, Debug)]
pub struct CallerMmsJournalRecord<'a> {
    /// Unique retained opaque journal entry identity.
    pub entry_id: &'a [u8],
    /// Four/six-octet occurrence time using the store's existing codec profile.
    pub time: &'a [u8],
    /// Nondecreasing application clock key, consistent with the store's time conversion.
    pub time_key: u64,
    /// Ordered variable labels, one per original member, independent of MMS object scope.
    pub tags: &'a [&'a [u8]],
}
/// Failure before publishing either the model mutation or journal entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsLoggedWriteError {
    /// Complete model staging failure.
    Model(CallerMmsModelError),
    /// Complete journal Data/clock/identity/storage admission failure.
    Journal(VariableAccessError),
    /// Missing or excess labels relative to original Write members.
    TagCount {
        /// Required labels.
        expected: usize,
        /// Supplied labels.
        actual: usize,
    },
    /// Two resulting parent objects use the same local journal label.
    DuplicateTag {
        /// First label position.
        first: usize,
        /// Duplicate label position.
        second: usize,
    },
}
impl core::fmt::Display for CallerMmsLoggedWriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Model(error) => error.fmt(f),
            Self::Journal(error) => error.fmt(f),
            Self::TagCount { expected, actual } => {
                write!(f, "logged write requires {expected} labels, got {actual}")
            }
            Self::DuplicateTag { first, second } => {
                write!(f, "logged write label {second} duplicates {first}")
            }
        }
    }
}
impl core::error::Error for CallerMmsLoggedWriteError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Model(error) => Some(error),
            Self::Journal(error) => Some(error),
            _ => None,
        }
    }
}
impl CallerMmsModel<'_, '_, '_, '_> {
    /// Stage a whole local selected Write batch and publish its journal snapshot atomically.
    /// Complete parent candidates become one journal entry in original member order. Journal
    /// ID/time/labels/Data/storage limits are checked before any retained model/journal mutation.
    /// All Result failures preserve both stores; scratch may change during candidate staging.
    /// Successful publication uses the common journal/Data engines without allocation or callbacks.
    /// The application must authorize first and preflight wire success-response capacity before
    /// calling from a server handler. Prepared-response retry must not replay the mutation.
    /// This explicit policy does not install normative MMS Write transactions, LogControl triggers,
    /// reports, clock conversion, automatic eviction or association authorization.
    /// # Errors
    /// Wrong/duplicate label count, any selected-write staging failure or journal admission failure.
    /// # Panics
    /// Only if internal immutable staging/model invariants are violated during deterministic commit.
    pub fn write_selected_logged_atomic(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
    ) -> Result<(), CallerMmsLoggedWriteError> {
        Self::validate_record(variables, record)?;
        self.prepare_selected(variables, values, limits, scratch)
            .map_err(CallerMmsLoggedWriteError::Model)?;
        self.publish_logged(variables, scratch, journal, record)
    }
    /// Stage and authorize a complete Write before publishing model and journal snapshots together.
    /// Both aggregate and every member must permit; no policy callback runs during publication.
    /// Request/model staging failures precede policy. Journal admission is checked after permission.
    /// Denial preserves both retained stores; scratch and callback effects may change.
    /// Server response capacity and authenticated association context remain application responsibilities.
    /// # Errors
    /// Label/model/journal failures or indexed aggregate/member access denial wrapped in Model.
    /// # Panics
    /// Only if internal immutable staging/model invariants are violated.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit caller buffers, two stores and per-operation application policy retain independent lifetimes"
    )]
    pub fn write_selected_logged_authorized_atomic(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        limits: CallerMmsWriteLimits,
        scratch: &mut [CallerMmsWriteBuffer<'_>],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
        policy: &mut impl super::super::CallerMmsAccessPolicy,
    ) -> Result<(), CallerMmsLoggedWriteError> {
        Self::validate_record(variables, record)?;
        self.prepare_selected(variables, values, limits, scratch)
            .map_err(CallerMmsLoggedWriteError::Model)?;
        self.authorize_staged(variables, values, scratch, policy)
            .map_err(CallerMmsLoggedWriteError::Model)?;
        self.publish_logged(variables, scratch, journal, record)
    }
    pub(super) fn validate_record(
        variables: BorrowedVariables<'_>,
        record: CallerMmsJournalRecord<'_>,
    ) -> Result<(), CallerMmsLoggedWriteError> {
        if record.tags.len() != variables.len() {
            return Err(CallerMmsLoggedWriteError::TagCount {
                expected: variables.len(),
                actual: record.tags.len(),
            });
        }
        for (second, tag) in record.tags.iter().enumerate() {
            if let Some(first) = record.tags[..second].iter().position(|other| other == tag) {
                return Err(CallerMmsLoggedWriteError::DuplicateTag { first, second });
            }
        }
        Ok(())
    }
    fn publish_logged(
        &mut self,
        variables: BorrowedVariables<'_>,
        scratch: &[CallerMmsWriteBuffer<'_>],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
    ) -> Result<(), CallerMmsLoggedWriteError> {
        let pairs = record.tags.iter().zip(scratch.iter()).map(|(tag, buffer)| {
            (
                *tag,
                buffer
                    .prepared()
                    .expect("fully staged complete model candidate"),
            )
        });
        journal
            .append_values(record.entry_id, record.time, &pairs, record.time_key)
            .map_err(CallerMmsLoggedWriteError::Journal)?;
        self.commit_selected(variables, scratch);
        Ok(())
    }
}
