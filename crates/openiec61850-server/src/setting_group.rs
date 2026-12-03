//! Bounded setting-group control state machine.
//!
//! Standard baseline: IEC 61850-7-2:2010+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use alloc::borrow::Cow;
#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::error::Error;
use core::fmt;

use openiec61850_mms::data::{DataError, DataLimits, decode_data_borrowed_with_limits};

use crate::report_control::AssociationId;
use openiec61850_mms::server::{
    CallerMmsReportAssociation,
    setting_group::{SettingGroupState, SettingStateError},
};

/// Setting-group resource and edit-session limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingGroupLimits {
    /// Maximum groups.
    pub max_groups: usize,
    /// Maximum setting values per group.
    pub max_settings_per_group: usize,
    /// Maximum encoded bytes in one setting value.
    pub max_value_octets: usize,
    /// Maximum encoded bytes across all committed groups.
    pub max_total_octets: usize,
    /// Edit-session duration in the caller's monotonic time domain.
    pub edit_timeout: u64,
}

impl Default for SettingGroupLimits {
    fn default() -> Self {
        Self {
            max_groups: 64,
            max_settings_per_group: 4096,
            max_value_octets: 1024 * 1024,
            max_total_octets: 16 * 1024 * 1024,
            edit_timeout: 60_000,
        }
    }
}

/// Observable edit ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EditSession {
    /// Editing association.
    pub owner: AssociationId,
    /// One-based group number.
    pub group: u16,
    /// Absolute edit deadline.
    pub deadline: u64,
}

/// Application boundary used for atomic activation.
pub trait SettingGroupHandler {
    /// Application-defined validation/activation error.
    type Error;

    /// Applies a complete committed setting group. On error, leave application state unchanged:
    /// the library cannot undo external side effects.
    ///
    /// # Errors
    ///
    /// Returns an application error without changing `ActSG`.
    fn activate(&mut self, group: u16, values: &[Vec<u8>]) -> Result<(), Self::Error>;
}

impl<F, E> SettingGroupHandler for F
where
    F: FnMut(u16, &[Vec<u8>]) -> Result<(), E>,
{
    type Error = E;

    fn activate(&mut self, group: u16, values: &[Vec<u8>]) -> Result<(), Self::Error> {
        self(group, values)
    }
}

/// Setting-group construction, access, validation, or application failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SettingGroupError<E = Infallible> {
    /// Limits or initial group shape are invalid.
    InvalidConfiguration,
    /// One-based group number is outside `NumOfSG`.
    UnknownGroup(u16),
    /// Setting index is outside the selected group.
    UnknownSetting(usize),
    /// Another association owns `EditSG`.
    EditOwned,
    /// Requester has no live matching edit session.
    NoEditSession,
    /// Edit deadline arithmetic overflowed.
    TimeOverflow,
    /// Encoded value failed bounded MMS Data validation.
    Data(DataError),
    /// Working or committed setting values exceed the total byte bound or storage is unavailable.
    TotalLimit(usize),
    /// Application rejected group activation.
    Application(E),
}

impl<E: fmt::Display> fmt::Display for SettingGroupError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration => {
                formatter.write_str("invalid setting-group configuration")
            }
            Self::UnknownGroup(group) => write!(formatter, "unknown setting group {group}"),
            Self::UnknownSetting(index) => write!(formatter, "unknown setting index {index}"),
            Self::EditOwned => {
                formatter.write_str("setting group is edited by another association")
            }
            Self::NoEditSession => formatter.write_str("no matching setting-group edit session"),
            Self::TimeOverflow => formatter.write_str("setting-group edit deadline overflow"),
            Self::Data(error) => error.fmt(formatter),
            Self::TotalLimit(limit) => write!(formatter, "setting values exceed limit {limit}"),
            Self::Application(error) => {
                write!(formatter, "setting-group activation failed: {error}")
            }
        }
    }
}

impl<E: Error + 'static> Error for SettingGroupError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            Self::Application(error) => Some(error),
            _ => None,
        }
    }
}

/// Runtime-independent SGCB state and committed setting values.
#[derive(Clone, Debug)]
pub struct SettingGroupControl {
    limits: SettingGroupLimits,
    groups: Vec<SettingValues>,
    committed_octets: usize,
    state: SettingGroupState,
    working: Option<SettingValues>,
}

#[derive(Clone, Debug)]
struct SettingValues {
    values: Vec<Vec<u8>>,
    octets: usize,
}

impl SettingGroupControl {
    /// Immutable construction and edit-session limits.
    pub const fn limits(&self) -> SettingGroupLimits {
        self.limits
    }

    /// Validates initial groups and creates an SGCB with group 1 active.
    ///
    /// # Errors
    ///
    /// Returns [`SettingGroupError::InvalidConfiguration`] or MMS Data validation errors.
    pub fn new(
        groups: Vec<Vec<Vec<u8>>>,
        limits: SettingGroupLimits,
    ) -> Result<Self, SettingGroupError> {
        if groups.is_empty()
            || groups.len() > limits.max_groups
            || limits.max_groups == 0
            || limits.max_settings_per_group == 0
            || limits.max_value_octets == 0
            || limits.max_total_octets < limits.max_value_octets
            || limits.edit_timeout == 0
            || groups.len() > usize::from(u16::MAX)
        {
            return Err(SettingGroupError::InvalidConfiguration);
        }
        let shape = groups[0].len();
        if shape == 0
            || shape > limits.max_settings_per_group
            || groups.iter().any(|group| group.len() != shape)
        {
            return Err(SettingGroupError::InvalidConfiguration);
        }
        let mut total = 0usize;
        let mut committed = Vec::with_capacity(groups.len());
        for values in groups {
            let mut octets = 0usize;
            for value in &values {
                octets = octets
                    .checked_add(value.len())
                    .ok_or(SettingGroupError::InvalidConfiguration)?;
                validate_value(value, limits.max_value_octets)?;
            }
            total = total
                .checked_add(octets)
                .ok_or(SettingGroupError::InvalidConfiguration)?;
            committed.push(SettingValues { values, octets });
        }
        if total > limits.max_total_octets {
            return Err(SettingGroupError::InvalidConfiguration);
        }
        let group_count =
            u16::try_from(committed.len()).map_err(|_| SettingGroupError::InvalidConfiguration)?;
        Ok(Self {
            limits,
            groups: committed,
            committed_octets: total,
            state: SettingGroupState::new(group_count, 1, limits.edit_timeout)
                .map_err(state_error)?,
            working: None,
        })
    }

    /// Borrow one committed group without creating or exposing an edit session.
    pub fn committed_values(&self, group: u16) -> Option<&[Vec<u8>]> {
        self.groups
            .get(usize::from(group.checked_sub(1)?))
            .map(|group| group.values.as_slice())
    }
    /// Observe an unexpired reservation without mutating its owner.
    pub fn current_edit(&self, now: u64) -> Option<EditSession> {
        self.state.current_edit(now).map(|e| EditSession {
            owner: AssociationId(e.owner.id),
            group: e.group,
            deadline: e.deadline,
        })
    }
    /// Borrow a private working value only for the association holding the live edit session.
    pub fn read_edit(&self, owner: AssociationId, index: usize, now: u64) -> Option<&[u8]> {
        self.edit_value_and_capacity(owner, index, now)
            .map(|(value, _)| value)
    }

    pub(crate) fn edit_value_and_capacity(
        &self,
        owner: AssociationId,
        index: usize,
        now: u64,
    ) -> Option<(&[u8], usize)> {
        self.current_edit(now).filter(|edit| edit.owner == owner)?;
        let working = self.working.as_ref()?;
        let value = working.values.get(index)?;
        let capacity = self.limits.max_total_octets - (working.octets - value.len());
        Some((value, capacity))
    }

    /// Returns `NumOfSG`.
    #[must_use]
    pub const fn group_count(&self) -> u16 {
        self.state.group_count()
    }

    /// Returns `ActSG`.
    #[must_use]
    pub const fn active_group(&self) -> u16 {
        self.state.active_group()
    }

    /// Returns `LActTm` in the caller's time domain.
    #[must_use]
    pub const fn last_activation_time(&self) -> u64 {
        self.state.last_activation_time()
    }

    /// Returns the live edit session after expiring it at `now`.
    pub fn edit_session(&mut self, now: u64) -> Option<EditSession> {
        self.expire(now);
        self.current_edit(now)
    }

    /// Acquires `EditSG` and copies committed values into a private working set.
    ///
    /// # Errors
    ///
    /// Returns an ownership, group, time or storage error.
    pub fn select_edit(
        &mut self,
        owner: AssociationId,
        group: u16,
        now: u64,
    ) -> Result<(), SettingGroupError> {
        self.expire(now);
        let index = self.group_index(group)?;
        let mut candidate = self.state;
        candidate
            .select(identity(owner), group, now)
            .map_err(state_error)?;
        let source = &self.groups[index];
        let storage_error = |_| SettingGroupError::TotalLimit(self.limits.max_total_octets);
        let mut values = Vec::new();
        values
            .try_reserve_exact(source.values.len())
            .map_err(storage_error)?;
        for encoded in &source.values {
            let mut copy = Vec::new();
            copy.try_reserve_exact(encoded.len())
                .map_err(storage_error)?;
            copy.extend_from_slice(encoded);
            values.push(copy);
        }
        self.working = Some(SettingValues {
            values,
            octets: source.octets,
        });
        self.state = candidate;
        Ok(())
    }

    /// Replaces one value in the private edit set.
    ///
    /// # Errors
    ///
    /// Returns an edit-session, index, storage or MMS Data validation error.
    pub fn write(
        &mut self,
        owner: AssociationId,
        setting_index: usize,
        encoded_value: &[u8],
        now: u64,
    ) -> Result<(), SettingGroupError> {
        self.write_value(owner, setting_index, Cow::Borrowed(encoded_value), now)
    }

    pub(crate) fn write_owned(
        &mut self,
        owner: AssociationId,
        setting_index: usize,
        encoded_value: Vec<u8>,
        now: u64,
    ) -> Result<(), SettingGroupError> {
        self.write_value(owner, setting_index, Cow::Owned(encoded_value), now)
    }

    fn write_value(
        &mut self,
        owner: AssociationId,
        setting_index: usize,
        encoded_value: Cow<'_, [u8]>,
        now: u64,
    ) -> Result<(), SettingGroupError> {
        self.require_owner(owner, now)?;
        validate_value(&encoded_value, self.limits.max_value_octets)?;
        let working = self
            .working
            .as_mut()
            .ok_or(SettingGroupError::NoEditSession)?;
        let slot = working
            .values
            .get_mut(setting_index)
            .ok_or(SettingGroupError::UnknownSetting(setting_index))?;
        let proposed = (working.octets - slot.len())
            .checked_add(encoded_value.len())
            .ok_or(SettingGroupError::TotalLimit(self.limits.max_total_octets))?;
        if proposed > self.limits.max_total_octets {
            return Err(SettingGroupError::TotalLimit(self.limits.max_total_octets));
        }
        *slot = match encoded_value {
            Cow::Owned(value) => value,
            Cow::Borrowed(value) => {
                let mut replacement = Vec::new();
                replacement
                    .try_reserve_exact(value.len())
                    .map_err(|_| SettingGroupError::TotalLimit(self.limits.max_total_octets))?;
                replacement.extend_from_slice(value);
                replacement
            }
        };
        working.octets = proposed;
        Ok(())
    }

    /// Implements `CnfEdit`: atomically commits the private edit set and releases ownership.
    ///
    /// # Errors
    ///
    /// Returns an edit-session or total-resource error without changing committed values.
    pub fn confirm_edit(
        &mut self,
        owner: AssociationId,
        now: u64,
    ) -> Result<(), SettingGroupError> {
        self.require_owner(owner, now)?;
        let edit = self
            .current_edit(now)
            .ok_or(SettingGroupError::NoEditSession)?;
        let working = self
            .working
            .as_ref()
            .ok_or(SettingGroupError::NoEditSession)?;
        let index = self.group_index(edit.group)?;
        let replaced = self.groups[index].octets;
        let proposed = (self.committed_octets - replaced)
            .checked_add(working.octets)
            .ok_or(SettingGroupError::TotalLimit(self.limits.max_total_octets))?;
        if proposed > self.limits.max_total_octets {
            return Err(SettingGroupError::TotalLimit(self.limits.max_total_octets));
        }
        self.groups[index] = self
            .working
            .take()
            .ok_or(SettingGroupError::NoEditSession)?;
        self.committed_octets = proposed;
        self.state.cancel(identity(owner));
        Ok(())
    }

    /// Atomically applies a committed group and updates `ActSG`/`LActTm` on success.
    ///
    /// # Errors
    ///
    /// Returns an unknown-group or application error.
    pub fn activate<H>(
        &mut self,
        group: u16,
        now: u64,
        handler: &mut H,
    ) -> Result<(), SettingGroupError<H::Error>>
    where
        H: SettingGroupHandler,
    {
        let index = self.group_index(group)?;
        handler
            .activate(group, &self.groups[index].values)
            .map_err(SettingGroupError::Application)?;
        self.state.activate(group, now).map_err(state_error)?;
        Ok(())
    }

    /// Stage only the lifecycle change for a server event transaction.
    pub(crate) fn stage_activation(
        &mut self,
        group: u16,
        now: u64,
    ) -> Result<SettingGroupState, SettingStateError> {
        let previous = self.state;
        self.state.activate(group, now)?;
        Ok(previous)
    }

    /// Restore the lifecycle state returned by this control's staged activation.
    pub(crate) fn restore_activation(&mut self, previous: SettingGroupState) {
        self.state = previous;
    }

    /// Cancels an owned edit session.
    pub fn cancel_edit(&mut self, owner: AssociationId) {
        if self.state.cancel(identity(owner)) {
            self.working = None;
        }
    }
    /// Releases edit ownership when an association disconnects.
    pub fn disconnect(&mut self, owner: AssociationId) {
        self.cancel_edit(owner);
    }
    pub(crate) fn expire(&mut self, now: u64) {
        if self.state.expire(now) {
            self.working = None;
        }
    }
    fn require_owner(&mut self, owner: AssociationId, now: u64) -> Result<(), SettingGroupError> {
        self.expire(now);
        self.state
            .require_owner(identity(owner), now)
            .map(|_| ())
            .map_err(state_error)
    }

    fn group_index<E>(&self, group: u16) -> Result<usize, SettingGroupError<E>> {
        self.state.group_index(group).map_err(state_error)
    }
}

fn identity(owner: AssociationId) -> CallerMmsReportAssociation {
    CallerMmsReportAssociation {
        id: owner.0,
        generation: 0,
    }
}
fn state_error<E>(error: SettingStateError) -> SettingGroupError<E> {
    match error {
        SettingStateError::Configuration => SettingGroupError::InvalidConfiguration,
        SettingStateError::Group(g) => SettingGroupError::UnknownGroup(g),
        SettingStateError::Owned => SettingGroupError::EditOwned,
        SettingStateError::NoEdit => SettingGroupError::NoEditSession,
        SettingStateError::TimeOverflow => SettingGroupError::TimeOverflow,
    }
}

fn validate_value(value: &[u8], limit: usize) -> Result<(), SettingGroupError> {
    decode_data_borrowed_with_limits(
        value,
        DataLimits {
            max_encoded_size: limit,
            max_value_octets: limit,
            ..DataLimits::default()
        },
    )
    .map(|_| ())
    .map_err(SettingGroupError::Data)
}

#[cfg(test)]
mod tests {
    use openiec61850_mms::data::{Data, encode_data};

    use super::*;

    fn encoded(value: i64) -> Vec<u8> {
        let mut output = Vec::new();
        encode_data(&Data::Integer(value), &mut output).expect("encode");
        output
    }

    #[test]
    fn edit_is_private_until_confirmation_and_times_out() {
        let mut control = SettingGroupControl::new(
            vec![vec![encoded(1)], vec![encoded(2)]],
            SettingGroupLimits {
                edit_timeout: 10,
                ..SettingGroupLimits::default()
            },
        )
        .expect("control");
        let owner = AssociationId(1);
        control.select_edit(owner, 2, 0).expect("select");
        control.write(owner, 0, &encoded(3), 1).expect("write");
        assert_eq!(
            control.select_edit(AssociationId(2), 1, 2),
            Err(SettingGroupError::EditOwned)
        );
        control.expire(9);
        assert!(control.working.is_some());
        control.expire(10);
        assert!(control.working.is_none());
        assert!(control.current_edit(9).is_none());
        assert_eq!(
            control.confirm_edit(owner, 10),
            Err(SettingGroupError::NoEditSession)
        );
        let next_owner = AssociationId(2);
        control.select_edit(next_owner, 2, 10).unwrap();
        assert_eq!(
            control.read_edit(next_owner, 0, 10),
            Some(encoded(2).as_slice())
        );
    }

    #[test]
    fn reselect_restarts_private_edit_only_for_the_live_owner() {
        let mut control = SettingGroupControl::new(
            vec![vec![encoded(1)], vec![encoded(2)]],
            SettingGroupLimits {
                edit_timeout: 10,
                ..SettingGroupLimits::default()
            },
        )
        .unwrap();
        let owner = AssociationId(1);
        let other = AssociationId(2);
        control.select_edit(owner, 2, 1).unwrap();
        control.write(owner, 0, &encoded(9), 2).unwrap();
        let before = control.current_edit(2).unwrap();
        assert!(control.select_edit(owner, 3, 3).is_err());
        assert_eq!(
            control.select_edit(other, 2, 3),
            Err(SettingGroupError::EditOwned)
        );
        assert_eq!(control.current_edit(3), Some(before));
        assert_eq!(control.read_edit(owner, 0, 3), Some(encoded(9).as_slice()));
        assert_eq!(control.read_edit(other, 0, 3), None);

        control.select_edit(owner, 2, 4).unwrap();
        assert_eq!(control.read_edit(owner, 0, 11), Some(encoded(2).as_slice()));
        assert_eq!(control.current_edit(11).unwrap().deadline, 14);
        assert!(control.current_edit(14).is_none());
    }

    #[test]
    fn edit_capacity_credits_only_the_value_being_replaced() {
        let short = encoded(1);
        let long = encoded(256);
        let limit = short.len() + long.len();
        let mut control = SettingGroupControl::new(
            vec![vec![short.clone(), short.clone()]],
            SettingGroupLimits {
                max_value_octets: long.len(),
                max_total_octets: limit,
                ..SettingGroupLimits::default()
            },
        )
        .unwrap();
        let owner = AssociationId(1);
        control.select_edit(owner, 1, 0).unwrap();
        assert_eq!(
            control.edit_value_and_capacity(owner, 0, 0),
            Some((short.as_slice(), long.len()))
        );
        control.write(owner, 0, &long, 1).unwrap();
        assert_eq!(
            control.edit_value_and_capacity(owner, 1, 1),
            Some((short.as_slice(), short.len()))
        );
        assert_eq!(
            control.write(owner, 1, &long, 1),
            Err(SettingGroupError::TotalLimit(limit))
        );
        assert_eq!(control.read_edit(owner, 1, 1), Some(short.as_slice()));
    }

    #[test]
    fn confirm_quota_refusal_preserves_staging_for_retry() {
        let short = encoded(1);
        let large = encoded(256);
        let limit = short.len() * 2;
        let mut control = SettingGroupControl::new(
            vec![vec![short.clone()], vec![short.clone()]],
            SettingGroupLimits {
                max_value_octets: large.len(),
                max_total_octets: limit,
                ..SettingGroupLimits::default()
            },
        )
        .unwrap();
        let owner = AssociationId(1);
        control.select_edit(owner, 2, 0).unwrap();
        control.write(owner, 0, &large, 1).unwrap();
        assert_eq!(control.working.as_ref().unwrap().octets, large.len());
        let edit = control.current_edit(1);
        assert_eq!(
            control.confirm_edit(owner, 2),
            Err(SettingGroupError::TotalLimit(limit))
        );
        assert_eq!(control.current_edit(2), edit);
        assert_eq!(control.read_edit(owner, 0, 2), Some(large.as_slice()));
        assert_eq!(
            control.committed_values(2).unwrap(),
            core::slice::from_ref(&short)
        );
        assert_eq!(control.active_group(), 1);

        let replacement = encoded(2);
        control.write(owner, 0, &replacement, 3).unwrap();
        assert_eq!(control.working.as_ref().unwrap().octets, replacement.len());
        control.confirm_edit(owner, 4).unwrap();
        assert_eq!(
            control.confirm_edit(owner, 5),
            Err(SettingGroupError::NoEditSession)
        );
        assert_eq!(control.committed_values(2).unwrap(), &[replacement]);
        assert_eq!(control.active_group(), 1);
    }

    #[test]
    fn confirms_and_atomically_activates_group() {
        let mut control = SettingGroupControl::new(
            vec![vec![encoded(1)], vec![encoded(2)]],
            SettingGroupLimits::default(),
        )
        .expect("control");
        let owner = AssociationId(1);
        control.select_edit(owner, 2, 0).expect("select");
        let staged = encoded(256);
        let storage = staged.as_ptr();
        control.write_owned(owner, 0, staged, 1).expect("write");
        assert_eq!(control.read_edit(owner, 0, 1).unwrap().as_ptr(), storage);
        control.confirm_edit(owner, 2).expect("confirm");
        assert_eq!(
            control.committed_octets,
            encoded(1).len() + encoded(256).len()
        );
        let mut handler = |_group, values: &[Vec<u8>]| {
            assert_eq!(values[0], encoded(256));
            Ok::<_, &'static str>(())
        };
        control.activate(2, 3, &mut handler).expect("activate");
        assert_eq!(control.active_group(), 2);
        assert_eq!(control.last_activation_time(), 3);
        let shorter = encoded(4);
        control.select_edit(owner, 2, 4).unwrap();
        control.write(owner, 0, &shorter, 5).unwrap();
        control.confirm_edit(owner, 6).unwrap();
        assert_eq!(control.committed_octets, encoded(1).len() + shorter.len());
        assert_eq!(control.committed_values(2).unwrap(), &[shorter]);
        assert_eq!(control.last_activation_time(), 3);
    }
}
