//! Typed committed/working arrays sharing the same SGCB lifecycle as the owned server.
use super::{CallerMmsReportAssociation, CallerSettingEdit, SettingGroupState, SettingStateError};
use crate::server::{CallerMmsValue, CallerMmsValueError};
/// Explicit resource/time profile; committed and working bytes remain application owned.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingGroupLimits {
    /// Maximum groups.
    pub maximum_groups: usize,
    /// Maximum values in one group.
    pub maximum_settings: usize,
    /// Maximum bytes in one complete encoded value.
    pub maximum_value_bytes: usize,
    /// Maximum committed bytes across groups, also bounds a private working set.
    pub maximum_total_bytes: usize,
    /// Positive millisecond private edit timeout.
    pub edit_timeout: u64,
}
impl Default for CallerSettingGroupLimits {
    fn default() -> Self {
        Self {
            maximum_groups: 64,
            maximum_settings: 4096,
            maximum_value_bytes: 1024 * 1024,
            maximum_total_bytes: 16 * 1024 * 1024,
            edit_timeout: 60000,
        }
    }
}
/// Shared caller setting storage/lifecycle/application refusal.
#[derive(Clone, Eq, PartialEq)]
pub enum CallerSettingGroupError<E = core::convert::Infallible> {
    /// Inconsistent shapes, schemas, quotas or checked size overflow.
    Configuration,
    /// Original lifecycle refusal.
    State(SettingStateError),
    /// Unknown value position.
    Setting(usize),
    /// Original typed value/storage refusal.
    Value(CallerMmsValueError),
    /// Committed/private byte limit would be exceeded.
    Total,
    /// Application rejected activation; committed selection stays unchanged.
    Application(E),
}
// Do not invoke opaque backend/application formatters through ordinary diagnostics.
impl<E: core::fmt::Debug> core::fmt::Debug for CallerSettingGroupError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Configuration => f.write_str("Configuration"),
            Self::State(value_0) => f.debug_tuple("State").field(value_0).finish(),
            Self::Setting(value_0) => f.debug_tuple("Setting").field(value_0).finish(),
            Self::Value(value_0) => f.debug_tuple("Value").field(value_0).finish(),
            Self::Total => f.write_str("Total"),
            Self::Application(_) => f.debug_tuple("Application").field(&"[REDACTED]").finish(),
        }
    }
}

impl<E: core::fmt::Debug> core::fmt::Display for CallerSettingGroupError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "caller settings: {self:?}")
    }
}
impl<E: core::fmt::Debug + 'static> core::error::Error for CallerSettingGroupError<E> {}
/// Read-only complete committed group passed to application activation without owned containers.
#[derive(Clone, Copy)]
pub struct CallerSettingValues<'a, 'schema, 'memory> {
    values: &'a [CallerMmsValue<'schema, 'memory>],
}
impl CallerSettingValues<'_, '_, '_> {
    /// Number of values, in original binding order.
    pub const fn len(&self) -> usize {
        self.values.len()
    }
    /// Whether the group has no settings.
    pub const fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
    /// Decode one original value with its retained validation quotas.
    /// # Errors
    /// Internal codec invariant failure; attachment/mutations preserve validated values.
    pub fn value(
        &self,
        index: usize,
    ) -> Result<crate::data::BorrowedData<'_>, CallerMmsValueError> {
        self.values
            .get(index)
            .ok_or(CallerMmsValueError::TypeMismatch)?
            .value()
    }
    /// Complete original validated value encoding at a bound position.
    pub fn encoded(&self, index: usize) -> Option<&[u8]> {
        self.values.get(index).map(CallerMmsValue::encoded)
    }
}
/// Application activation admission. On failure application state must remain unchanged.
pub trait CallerSettingGroupHandler {
    /// Application-defined rejection.
    type Error;
    /// Apply one complete original committed group atomically at the application boundary.
    /// # Errors
    /// Application validation or actuation refusal.
    fn activate(
        &mut self,
        group: u16,
        values: CallerSettingValues<'_, '_, '_>,
    ) -> Result<(), Self::Error>;
}
impl<F, E> CallerSettingGroupHandler for F
where
    F: for<'a, 's, 'm> FnMut(u16, CallerSettingValues<'a, 's, 'm>) -> Result<(), E>,
{
    type Error = E;
    fn activate(&mut self, group: u16, values: CallerSettingValues<'_, '_, '_>) -> Result<(), E> {
        self(group, values)
    }
}
/// Original typed group slots in group-major order, plus one separate private working set.
/// No allocator, XML, model duplicate, implicit event publication or physical I/O is used.
pub struct CallerSettingGroup<'slots, 'schema, 'memory> {
    state: SettingGroupState,
    settings: usize,
    groups: &'slots mut [CallerMmsValue<'schema, 'memory>],
    working: &'slots mut [CallerMmsValue<'schema, 'memory>],
    limits: CallerSettingGroupLimits,
}
impl<'slots, 'schema, 'memory> CallerSettingGroup<'slots, 'schema, 'memory> {
    /// Attach complete initial committed and private typed arrays without changing any bytes.
    /// Every group/working position must have the same complete schema; quotas cover all groups.
    /// # Errors
    /// Invalid shape/schema/limits/initial selection or committed byte bounds.
    pub fn attach(
        groups: &'slots mut [CallerMmsValue<'schema, 'memory>],
        working: &'slots mut [CallerMmsValue<'schema, 'memory>],
        count: u16,
        active: u16,
        limits: CallerSettingGroupLimits,
    ) -> Result<Self, CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        let settings = working.len();
        if settings == 0
            || settings > limits.maximum_settings
            || usize::from(count) > limits.maximum_groups
            || groups.len()
                != usize::from(count)
                    .checked_mul(settings)
                    .ok_or(E::Configuration)?
            || limits.maximum_value_bytes == 0
            || limits.maximum_total_bytes < limits.maximum_value_bytes
        {
            return Err(E::Configuration);
        }
        let state = SettingGroupState::new(count, active, limits.edit_timeout).map_err(E::State)?;
        let mut total = 0usize;
        for (i, value) in groups.iter().enumerate() {
            if value.schema().is_none()
                || value.schema() != working[i % settings].schema()
                || value.encoded().len() > limits.maximum_value_bytes
            {
                return Err(E::Configuration);
            }
            total = total.checked_add(value.encoded().len()).ok_or(E::Total)?;
        }
        let mut private_total = 0usize;
        for value in working.iter() {
            if value.encoded().len() > limits.maximum_value_bytes {
                return Err(E::Configuration);
            }
            private_total = private_total
                .checked_add(value.encoded().len())
                .ok_or(E::Total)?;
        }
        if private_total > limits.maximum_total_bytes {
            return Err(E::Total);
        }
        if total > limits.maximum_total_bytes {
            return Err(E::Total);
        }
        Ok(Self {
            state,
            settings,
            groups,
            working,
            limits,
        })
    }
    /// Shared original ownership/active-selection state.
    pub const fn state(&self) -> &SettingGroupState {
        &self.state
    }
    pub(super) fn binding_schema_matches(
        &self,
        index: usize,
        schema: crate::variable_access::type_description::BorrowedType<'_>,
    ) -> bool {
        index < self.settings
            && self.working[index].schema() == Some(schema)
            && self
                .groups
                .iter()
                .skip(index)
                .step_by(self.settings)
                .all(|value| value.schema() == Some(schema))
    }
    /// Borrow a complete committed group without selecting an edit.
    pub fn committed(&self, group: u16) -> Option<CallerSettingValues<'_, 'schema, 'memory>> {
        let index = self.state.group_index(group).ok()? * self.settings;
        Some(CallerSettingValues {
            values: &self.groups[index..index + self.settings],
        })
    }
    /// Read one private value only for the exact original live owner/generation.
    pub fn read_edit(
        &self,
        owner: CallerMmsReportAssociation,
        index: usize,
        now: u64,
    ) -> Option<&[u8]> {
        self.state.current_edit(now).filter(|e| e.owner == owner)?;
        self.working.get(index).map(CallerMmsValue::encoded)
    }
    /// Earliest live edit deadline; no physical work or value copying occurs while polling.
    pub fn wake_at(&self, now: u64) -> Option<u64> {
        self.state.current_edit(now).map(|e| e.deadline)
    }
    /// Expire the original private view; bytes are retained but no longer observable as an edit.
    pub fn expire(&mut self, now: u64) -> bool {
        self.state.expire(now)
    }
    pub(super) fn private_value(
        &self,
        owner: CallerMmsReportAssociation,
        index: usize,
        now: u64,
    ) -> Result<&CallerMmsValue<'schema, 'memory>, CallerSettingGroupError> {
        self.current_edit(now)
            .filter(|e| e.owner == owner)
            .ok_or(CallerSettingGroupError::State(SettingStateError::NoEdit))?;
        self.working
            .get(index)
            .ok_or(CallerSettingGroupError::Setting(index))
    }
    pub(super) fn committed_value(
        &self,
        group: u16,
        index: usize,
    ) -> Option<&CallerMmsValue<'schema, 'memory>> {
        if index >= self.settings {
            return None;
        }
        let group = self.state.group_index(group).ok()?;
        self.groups.get(group * self.settings + index)
    }
    pub(super) fn validate_select(
        &self,
        owner: CallerMmsReportAssociation,
        group: u16,
        now: u64,
    ) -> Result<SettingGroupState, CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        let mut candidate = self.state;
        candidate.select(owner, group, now).map_err(E::State)?;
        let index = candidate.group_index(group).map_err(E::State)? * self.settings;
        for (source, target) in self.groups[index..index + self.settings]
            .iter()
            .zip(self.working.iter())
        {
            target
                .validate_encoded(source.encoded())
                .map_err(E::Value)?;
        }
        Ok(candidate)
    }
    pub(super) fn validate_edit_write(
        &self,
        owner: CallerMmsReportAssociation,
        index: usize,
        encoded: &[u8],
        now: u64,
    ) -> Result<(), CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        let target = self.private_value(owner, index, now)?;
        if encoded.len() > self.limits.maximum_value_bytes {
            return Err(E::Total);
        }
        target.validate_encoded(encoded).map_err(E::Value)?;
        let total = self
            .working
            .iter()
            .try_fold(0usize, |sum, v| sum.checked_add(v.encoded().len()))
            .ok_or(E::Total)?;
        if total
            .checked_sub(target.encoded().len())
            .and_then(|n| n.checked_add(encoded.len()))
            .is_none_or(|n| n > self.limits.maximum_total_bytes)
        {
            return Err(E::Total);
        }
        Ok(())
    }
    pub(super) fn validate_confirm(
        &self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<usize, CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        let edit = self
            .current_edit(now)
            .filter(|e| e.owner == owner)
            .ok_or(E::State(SettingStateError::NoEdit))?;
        let index = self.state.group_index(edit.group).map_err(E::State)? * self.settings;
        let mut total = 0usize;
        for (i, value) in self.groups.iter().enumerate() {
            let length = if (index..index + self.settings).contains(&i) {
                self.working[i - index].encoded().len()
            } else {
                value.encoded().len()
            };
            total = total.checked_add(length).ok_or(E::Total)?;
        }
        if total > self.limits.maximum_total_bytes {
            return Err(E::Total);
        }
        for (target, source) in self.groups[index..index + self.settings]
            .iter()
            .zip(self.working.iter())
        {
            target
                .validate_encoded(source.encoded())
                .map_err(E::Value)?;
        }
        Ok(index)
    }
    /// Copy a whole committed group only after all private capacities/schema/ownership checks.
    /// # Errors
    /// Unknown group, foreign owner, timeout overflow or late private storage refusal.
    /// # Panics
    /// Only if immutable original value/storage invariants contradict complete preflight.
    pub fn select_edit(
        &mut self,
        owner: CallerMmsReportAssociation,
        group: u16,
        now: u64,
    ) -> Result<(), CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        self.state.expire(now);
        let candidate = self.validate_select(owner, group, now)?;
        let index = candidate.group_index(group).map_err(E::State)? * self.settings;
        for (source, target) in self.groups[index..index + self.settings]
            .iter()
            .zip(self.working.iter_mut())
        {
            target
                .set_encoded(source.encoded())
                .expect("complete private preflight");
        }
        self.state = candidate;
        Ok(())
    }
    /// Replace one complete private value; type/capacity/count refusal preserves private bytes.
    /// # Errors
    /// No original live edit, invalid position/value/schema or private total quota.
    pub fn write(
        &mut self,
        owner: CallerMmsReportAssociation,
        index: usize,
        encoded: &[u8],
        now: u64,
    ) -> Result<(), CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        self.state.require_owner(owner, now).map_err(E::State)?;
        self.validate_edit_write(owner, index, encoded, now)?;
        self.working[index].set_encoded(encoded).map_err(E::Value)
    }
    /// Commit every private value atomically to its original selected group, then release editing.
    /// Does not implicitly activate an active group's newly confirmed values in process storage.
    /// # Errors
    /// Expired/foreign owner, total quota or a late committed capacity refusal.
    /// # Panics
    /// Only if immutable original value/storage invariants contradict complete preflight.
    pub fn confirm_edit(
        &mut self,
        owner: CallerMmsReportAssociation,
        now: u64,
    ) -> Result<(), CallerSettingGroupError> {
        use CallerSettingGroupError as E;
        self.state.require_owner(owner, now).map_err(E::State)?;
        let index = self.validate_confirm(owner, now)?;
        for (target, source) in self.groups[index..index + self.settings]
            .iter_mut()
            .zip(self.working.iter())
        {
            target
                .set_encoded(source.encoded())
                .expect("complete committed preflight");
        }
        self.state.cancel(owner);
        Ok(())
    }
    /// Admit a committed group at the application boundary, then publish the common active state.
    /// Model/event integration is explicit; handlers must preserve application state on rejection.
    /// # Errors
    /// Unknown group or application refusal; no active metadata changes on refusal.
    /// # Panics
    /// Only if the unchanged original group disappears after successful validation.
    pub fn activate<H: CallerSettingGroupHandler>(
        &mut self,
        group: u16,
        now: u64,
        handler: &mut H,
    ) -> Result<(), CallerSettingGroupError<H::Error>> {
        let values = self.committed(group).ok_or(CallerSettingGroupError::State(
            SettingStateError::Group(group),
        ))?;
        handler
            .activate(group, values)
            .map_err(CallerSettingGroupError::Application)?;
        self.state
            .activate(group, now)
            .expect("original committed group validated");
        Ok(())
    }
    pub(super) fn publish_activation(&mut self, group: u16, now: u64) {
        self.state
            .activate(group, now)
            .expect("original group validated");
    }
    /// Release matching original ownership on explicit cancel/disconnect, never another generation.
    pub fn disconnect(&mut self, owner: CallerMmsReportAssociation) -> bool {
        self.state.cancel(owner)
    }
    /// Observe a live edit for metadata without changing its original expiry.
    pub fn current_edit(&self, now: u64) -> Option<CallerSettingEdit> {
        self.state.current_edit(now)
    }
}
