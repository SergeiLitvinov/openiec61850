//! Shared SGCB ownership/selection/activation lifecycle for owned and caller-memory storage.
use super::CallerMmsReportAssociation;
mod caller;
pub use caller::*;
/// Original generation-qualified private edit reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerSettingEdit {
    /// Original authenticated connection identity; numeric ID alone never transfers ownership.
    pub owner: CallerMmsReportAssociation,
    /// One-based selected group.
    pub group: u16,
    /// Absolute exclusive monotonic deadline.
    pub deadline: u64,
}
/// Shared lifecycle refusal; storage/application errors remain separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingStateError {
    /// Zero count/timeout or an out-of-range initial active group.
    Configuration,
    /// Unknown one-based group.
    Group(u16),
    /// Another original connection owns the live edit.
    Owned,
    /// No unexpired edit for this original connection.
    NoEdit,
    /// Deadline arithmetic overflow.
    TimeOverflow,
}
impl core::fmt::Display for SettingStateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "setting lifecycle: {self:?}")
    }
}
impl core::error::Error for SettingStateError {}
/// Common lifecycle only; never owns a second copy of process/committed/edit values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SettingGroupState {
    groups: u16,
    active: u16,
    activated: u64,
    timeout: u64,
    edit: Option<CallerSettingEdit>,
}
impl SettingGroupState {
    /// Construct fresh ownership with an explicit initial active group and monotonic timeout.
    /// # Errors
    /// Invalid count/initial selection or zero timeout.
    pub const fn new(groups: u16, active: u16, timeout: u64) -> Result<Self, SettingStateError> {
        if groups == 0 || active == 0 || active > groups || timeout == 0 {
            return Err(SettingStateError::Configuration);
        }
        Ok(Self {
            groups,
            active,
            activated: 0,
            timeout,
            edit: None,
        })
    }
    /// Number of committed groups.
    pub const fn group_count(&self) -> u16 {
        self.groups
    }
    /// Current one-based active group.
    pub const fn active_group(&self) -> u16 {
        self.active
    }
    /// Last successful activation in the supplied monotonic time domain.
    pub const fn last_activation_time(&self) -> u64 {
        self.activated
    }
    /// Observe the exact live edit without changing storage or ownership.
    pub fn current_edit(&self, now: u64) -> Option<CallerSettingEdit> {
        self.edit.filter(|e| now < e.deadline)
    }
    /// Whether original edit authority is retained, including an expired reservation
    /// that has not yet been explicitly expired/cancelled. Does not read a clock.
    pub const fn has_edit(&self) -> bool {
        self.edit.is_some()
    }
    /// Validate a one-based group and return its zero-based storage position.
    /// # Errors
    /// Zero or out-of-range group.
    pub const fn group_index(&self, group: u16) -> Result<usize, SettingStateError> {
        if group == 0 || group > self.groups {
            Err(SettingStateError::Group(group))
        } else {
            Ok((group - 1) as usize)
        }
    }
    /// Expire at the original deadline; storage owners discard their private working view too.
    pub fn expire(&mut self, now: u64) -> bool {
        if self.edit.is_some_and(|e| now >= e.deadline) {
            self.edit = None;
            true
        } else {
            false
        }
    }
    /// Select/reselect after the storage owner has preflighted copying a complete committed group.
    /// A caller may simulate this on a Copy candidate and publish after storage succeeds.
    /// # Errors
    /// Unknown group, live foreign owner or deadline overflow.
    pub fn select(
        &mut self,
        owner: CallerMmsReportAssociation,
        group: u16,
        now: u64,
    ) -> Result<(), SettingStateError> {
        self.expire(now);
        self.group_index(group)?;
        if self.edit.is_some_and(|e| e.owner != owner) {
            return Err(SettingStateError::Owned);
        }
        let deadline = now
            .checked_add(self.timeout)
            .ok_or(SettingStateError::TimeOverflow)?;
        self.edit = Some(CallerSettingEdit {
            owner,
            group,
            deadline,
        });
        Ok(())
    }
    /// Enforce the original unexpired connection, including generation.
    /// # Errors
    /// Missing/expired or foreign reservation.
    pub fn require_owner(
        &mut self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<CallerSettingEdit, SettingStateError> {
        self.expire(now);
        self.edit
            .filter(|e| e.owner == owner)
            .ok_or(SettingStateError::NoEdit)
    }
    /// Release only matching original ownership; returns whether a private view was retired.
    pub fn cancel(&mut self, owner: CallerMmsReportAssociation) -> bool {
        if self.edit.is_some_and(|e| e.owner == owner) {
            self.edit = None;
            true
        } else {
            false
        }
    }
    /// Publish activation after complete storage/model preflight and successful application work.
    /// # Errors
    /// Unknown group; no fields change on refusal.
    pub fn activate(&mut self, group: u16, now: u64) -> Result<(), SettingStateError> {
        self.group_index(group)?;
        self.active = group;
        self.activated = now;
        Ok(())
    }
}

mod binding;
pub use binding::*;

mod service;
pub(in crate::server) use service::SettingDataAccess;
pub use service::*;

mod projection;
pub use projection::{CallerSettingEventMapError, CallerSettingEventMapTarget};
mod publication;

mod group;
mod parent;
pub use group::*;

pub(in crate::server) use group::SettingDataBridge;
