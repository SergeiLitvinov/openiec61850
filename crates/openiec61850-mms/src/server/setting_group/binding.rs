//! SCL-derived initial configuration and activation in the original caller process model.
use super::{
    CallerSettingGroup, CallerSettingGroupError, CallerSettingGroupHandler,
    CallerSettingGroupLimits, SettingStateError,
};
use crate::{
    data::BorrowedData,
    server::{
        CallerMmsModel, CallerMmsModelError, CallerMmsValue, CallerMmsValueSeed, CallerMmsWrite,
    },
    variable_access::{
        ObjectName,
        type_description::{TypeLimits, decode_type_borrowed},
    },
};
pub(super) mod reengineering;
pub use reengineering::CallerSettingGroupDeclaration;
/// One original committed SG and private SE pair, never a synthetic second model.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingBinding<'a> {
    /// Original committed attribute.
    pub committed: ObjectName<'a>,
    /// Original private-edit attribute.
    pub editable: ObjectName<'a>,
    /// Complete original resolved type shared by both values.
    pub encoded_type: &'a [u8],
}
/// Role of an original SP.SGCB attribute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CallerSettingAttribute {
    /// NumOfSG.
    Number,
    /// ActSG.
    Active,
    /// EditSG.
    Edit,
    /// CnfEdit.
    Confirm,
    /// LActTm.
    LastActivation,
    /// Optional ResvTms.
    Reservation,
}
/// Complete immutable original SGCB attribute declaration.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingAttributeSeed<'a> {
    /// Exact lifecycle role.
    pub role: CallerSettingAttribute,
    /// Original scoped SP.SGCB name.
    pub name: ObjectName<'a>,
    /// Complete original resolved type.
    pub encoded_type: &'a [u8],
}
/// Immutable SCL startup declaration, containing no edit owner, private edits or handler.
#[derive(Clone, Copy, Debug)]
pub struct CallerSettingGroupSeed<'a> {
    /// Original SG/SE pairs, in group storage order.
    pub bindings: &'a [CallerSettingBinding<'a>],
    /// Original SP.SGCB fields; first five roles are mandatory and unique.
    pub attributes: &'a [CallerSettingAttributeSeed<'a>],
    /// Group-major original committed initial values.
    pub groups: &'a [CallerMmsValueSeed<'a>],
    /// Initial dormant working values, one per original binding.
    pub working: &'a [CallerMmsValueSeed<'a>],
    /// Original one-based initial active group.
    pub active_group: u16,
}
/// Startup/binding refusal; no live values or runtime ownership are changed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerSettingBindingError {
    /// Original edit authority must be explicitly expired/cancelled before reengineering.
    EditActive,
    /// Empty original transport leases, zero maximum or too many supplied sources.
    EngineeringSources,
    /// Target is neither the original model nor a newer generation in its namespace.
    ModelIdentity,
    /// Target active SG or raw SGCB metadata differs from the retained current runtime.
    ProcessImage,
    /// Invalid source topology, shape, configuration or permissions.
    Configuration,
    /// Original full schema/data/storage validation refused.
    Value,
    /// Original caller storage/lifecycle refused.
    Core(CallerSettingGroupError),
}
impl core::fmt::Display for CallerSettingBindingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "setting binding: {self:?}")
    }
}
impl core::error::Error for CallerSettingBindingError {}
/// Model-bound activation refusal; successful application work is never followed by fallible admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerSettingActivationError<E> {
    /// Different original model or source binding.
    Binding(CallerSettingBindingError),
    /// Complete original model assignment preflight refused.
    Model(CallerMmsModelError),
    /// Shared lifecycle or application refusal.
    Core(CallerSettingGroupError<E>),
    /// Original report/window/LCB/history admission refused before physical activation.
    Publication(crate::server::CallerMmsReportRuntimeError),
}
impl<E: core::fmt::Debug> core::fmt::Display for CallerSettingActivationError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "setting activation: {self:?}")
    }
}
impl<E: core::fmt::Debug + 'static> core::error::Error for CallerSettingActivationError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Binding(e) => Some(e),
            Self::Model(e) => Some(e),
            Self::Core(e) => Some(e),
            Self::Publication(e) => Some(e),
        }
    }
}
/// Fresh original group storage bound to the original process model for explicit activation.
pub struct CallerMmsSettingGroup<'seed, 'slots, 'schema, 'memory> {
    pub(super) core: CallerSettingGroup<'slots, 'schema, 'memory>,
    seed: CallerSettingGroupSeed<'seed>,
    identity: crate::server::model::ModelStorageIdentity,
    pub(super) activation: [u8; 8],
}
impl<'a> CallerSettingGroupSeed<'a> {
    /// Initialize all committed groups followed by dormant working slots in one transaction.
    /// Uses the original typed value initializer and one combined count/byte budget. A late
    /// working-slot refusal preserves even the first group's bytes and returns all buffers.
    /// Binding to the original protected model remains a separate explicit install step.
    /// # Errors
    /// Combined count, quotas, full schema/Data or target capacity refusal.
    pub fn initialize_storage<'memory, const N: usize>(
        &self,
        buffers: [&'memory mut [u8]; N],
        limits: crate::server::CallerMmsInitializationLimits,
    ) -> Result<
        [CallerMmsValue<'a, 'memory>; N],
        crate::server::CallerMmsInitializationFailure<'memory, N>,
    > {
        crate::server::initialize_caller_value_sets(&[self.groups, self.working], buffers, limits)
    }

    /// Bind an initialized contiguous startup array to the original model. The prefix contains
    /// all committed groups and the suffix the private working slots; no caller split arithmetic
    /// is needed. Wrong cardinality or any later binding refusal preserves all values.
    /// # Errors
    /// Cardinality, protected original model, initial values or lifecycle/storage refusal.
    pub fn install_storage<'slots, 'schema, 'memory>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        storage: &'slots mut [CallerMmsValue<'schema, 'memory>],
        types: TypeLimits,
        limits: CallerSettingGroupLimits,
    ) -> Result<CallerMmsSettingGroup<'a, 'slots, 'schema, 'memory>, CallerSettingBindingError>
    {
        if self.groups.len().checked_add(self.working.len()) != Some(storage.len()) {
            return Err(CallerSettingBindingError::Configuration);
        }
        let (groups, working) = storage.split_at_mut(self.groups.len());
        self.install(model, groups, working, types, limits)
    }

    pub(super) fn attribute(&self, role: CallerSettingAttribute) -> Option<ObjectName<'a>> {
        self.attributes
            .iter()
            .find(|a| a.role == role)
            .map(|a| a.name)
    }
    pub(super) fn validate(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
    ) -> Result<usize, CallerSettingBindingError> {
        use CallerSettingBindingError as E;
        let count = self.bindings.len();
        if count == 0
            || self.groups.is_empty()
            || !self.groups.len().is_multiple_of(count)
            || self.working.len() != count
            || self.attributes.len() < 5
            || self.attributes.len() > 6
        {
            return Err(E::Configuration);
        }
        let groups = self.groups.len() / count;
        if groups > usize::from(u16::MAX)
            || self.active_group == 0
            || usize::from(self.active_group) > groups
        {
            return Err(E::Configuration);
        }
        for role in [
            CallerSettingAttribute::Number,
            CallerSettingAttribute::Active,
            CallerSettingAttribute::Edit,
            CallerSettingAttribute::Confirm,
            CallerSettingAttribute::LastActivation,
        ] {
            if self.attribute(role).is_none() {
                return Err(E::Configuration);
            }
        }
        for (i, a) in self.attributes.iter().enumerate() {
            if self.attributes[..i]
                .iter()
                .any(|p| p.role == a.role || p.name == a.name)
            {
                return Err(E::Configuration);
            }
            let expected = decode_type_borrowed(a.encoded_type, types).map_err(|_| E::Value)?;
            if model.writable(a.name) != Some(false)
                || model.get(a.name).and_then(CallerMmsValue::schema) != Some(expected)
            {
                return Err(E::Configuration);
            }
        }
        for (i, b) in self.bindings.iter().enumerate() {
            if b.committed == b.editable
                || self.bindings[..i].iter().any(|p| {
                    p.committed == b.committed
                        || p.editable == b.editable
                        || p.committed == b.editable
                        || p.editable == b.committed
                })
            {
                return Err(E::Configuration);
            }
            let expected = decode_type_borrowed(b.encoded_type, types).map_err(|_| E::Value)?;
            for name in [b.committed, b.editable] {
                if self.attributes.iter().any(|a| a.name == name)
                    || model.writable(name) != Some(false)
                    || model.get(name).and_then(CallerMmsValue::schema) != Some(expected)
                {
                    return Err(E::Configuration);
                }
            }
        }
        Ok(groups)
    }
    /// Verify original source groups, exact full target declarations and protected raw SG/SE/SP
    /// fields before attaching storage. No activation handler, time source, event/history or peer
    /// authorization is installed. Initialize arrays using initialize_caller_values beforehand.
    /// Failure preserves every typed slot; it creates no partial runtime or process mutation.
    /// # Errors
    /// Invalid source/target/values/permissions/configuration or caller storage refusal.
    pub fn install<'slots, 'schema, 'memory>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        groups: &'slots mut [CallerMmsValue<'schema, 'memory>],
        working: &'slots mut [CallerMmsValue<'schema, 'memory>],
        types: TypeLimits,
        limits: CallerSettingGroupLimits,
    ) -> Result<CallerMmsSettingGroup<'a, 'slots, 'schema, 'memory>, CallerSettingBindingError>
    {
        use CallerSettingBindingError as E;
        let count = self.validate(model, types)?;
        if groups.len() != self.groups.len() || working.len() != self.working.len() {
            return Err(E::Configuration);
        }
        for (target, source) in groups
            .iter()
            .zip(self.groups)
            .chain(working.iter().zip(self.working))
        {
            let schema = decode_type_borrowed(source.encoded_type, types).map_err(|_| E::Value)?;
            if target.encoded() != source.encoded_value || target.schema() != Some(schema) {
                return Err(E::Configuration);
            }
        }
        for (i, binding) in self.bindings.iter().enumerate() {
            if model.get(binding.committed).map(CallerMmsValue::encoded)
                != Some(
                    self.groups[(usize::from(self.active_group) - 1) * self.bindings.len() + i]
                        .encoded_value,
                )
            {
                return Err(E::Configuration);
            }
        }
        let group_count = u16::try_from(count).map_err(|_| E::Configuration)?;
        let activation = [0, 0, 0, 0, 0, 0, 0, 0x60];
        for attribute in self.attributes {
            let expected = match attribute.role {
                CallerSettingAttribute::Number => BorrowedData::Unsigned(u64::from(group_count)),
                CallerSettingAttribute::Active => {
                    BorrowedData::Unsigned(u64::from(self.active_group))
                }
                CallerSettingAttribute::Edit | CallerSettingAttribute::Reservation => {
                    BorrowedData::Unsigned(0)
                }
                CallerSettingAttribute::Confirm => BorrowedData::Boolean(false),
                CallerSettingAttribute::LastActivation => BorrowedData::UtcTime(&activation),
            };
            if model
                .get(attribute.name)
                .ok_or(E::Configuration)?
                .value()
                .map_err(|_| E::Value)?
                != expected
            {
                return Err(E::Configuration);
            }
        }
        let core =
            CallerSettingGroup::attach(groups, working, group_count, self.active_group, limits)
                .map_err(E::Core)?;
        Ok(CallerMmsSettingGroup {
            core,
            seed: *self,
            identity: model.storage_identity(),
            activation,
        })
    }
}
impl<'seed, 'slots, 'schema, 'memory> CallerMmsSettingGroup<'seed, 'slots, 'schema, 'memory> {
    /// Exact common SP parent of all canonical metadata leaves, with original scope retained.
    /// Returns None for scalar bindings that do not form one canonical SP metadata hierarchy.
    pub fn parent_name(&self) -> Option<ObjectName<'seed>> {
        super::parent::parent(self.seed)
    }
    /// Contribute parent followed by five/six canonical original leaf names to a directory merger.
    /// This immutable engineering view grants no value/type disclosure or list membership authority.
    /// Names borrow the original seed, independently of mutable lifecycle state.
    /// # Errors
    /// Noncanonical scalar hierarchy or insufficient output slots; all output is preserved.
    /// # Panics
    /// Only if immutable installed metadata cardinality is internally violated.
    pub fn metadata_names_into(
        &self,
        names: &mut [ObjectName<'seed>],
    ) -> Result<usize, super::CallerSettingServiceError> {
        let parent = self
            .parent_name()
            .ok_or(super::CallerSettingServiceError::Target)?;
        let count = self.seed.attributes.len() + 1;
        if names.len() < count {
            return Err(super::CallerSettingServiceError::Workspace);
        }
        names[0] = parent;
        for (slot, role) in names[1..count].iter_mut().zip(super::parent::ROLES) {
            *slot = self
                .seed
                .attribute(role)
                .expect("installed complete metadata");
        }
        Ok(count)
    }
    pub(super) fn seed(&self) -> CallerSettingGroupSeed<'_> {
        self.seed
    }
    pub(super) fn check_model(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        types: TypeLimits,
    ) -> Result<(), CallerSettingBindingError> {
        if model.storage_identity() != self.identity {
            return Err(CallerSettingBindingError::Configuration);
        }
        self.seed.validate(model, types).map(|_| ())
    }
    pub(super) fn scalar(&self, role: CallerSettingAttribute, now: u64) -> BorrowedData<'_> {
        let edit = self.core.current_edit(now);
        match role {
            CallerSettingAttribute::Number => {
                BorrowedData::Unsigned(u64::from(self.core.state().group_count()))
            }
            CallerSettingAttribute::Active => {
                BorrowedData::Unsigned(u64::from(self.core.state().active_group()))
            }
            CallerSettingAttribute::Edit => {
                BorrowedData::Unsigned(edit.map_or(0, |e| u64::from(e.group)))
            }
            CallerSettingAttribute::Confirm => BorrowedData::Boolean(false),
            CallerSettingAttribute::LastActivation => BorrowedData::UtcTime(&self.activation),
            CallerSettingAttribute::Reservation => BorrowedData::Unsigned(
                edit.map_or(0, |e| e.deadline.saturating_sub(now).div_ceil(1000)),
            ),
        }
    }
    pub(super) fn activation_writes<'a, const N: usize, E>(
        &'a self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        utc: &'a [u8; 8],
        types: TypeLimits,
    ) -> Result<[CallerMmsWrite<'a>; N], CallerSettingActivationError<E>> {
        use CallerSettingActivationError as Error;
        self.check_model(model, types).map_err(Error::Binding)?;
        if self.seed.bindings.len().checked_add(2) != Some(N) {
            return Err(Error::Binding(CallerSettingBindingError::Configuration));
        }
        self.core
            .committed(group)
            .ok_or(Error::Core(CallerSettingGroupError::State(
                SettingStateError::Group(group),
            )))?;
        Ok(core::array::from_fn(|i| {
            self.activation_assignment(i, group, utc)
        }))
    }
    pub(super) fn activation_assignment<'a>(
        &'a self,
        i: usize,
        group: u16,
        utc: &'a [u8; 8],
    ) -> CallerMmsWrite<'a> {
        let count = self.seed.bindings.len();
        match i.cmp(&count) {
            core::cmp::Ordering::Less => CallerMmsWrite {
                name: self.seed.bindings[i].committed,
                value: self
                    .core
                    .committed_value(group, i)
                    .expect("complete original group")
                    .value()
                    .expect("validated committed value"),
            },
            core::cmp::Ordering::Equal => CallerMmsWrite {
                name: self
                    .seed
                    .attribute(CallerSettingAttribute::Active)
                    .expect("mandatory active attribute"),
                value: BorrowedData::Unsigned(u64::from(group)),
            },
            core::cmp::Ordering::Greater => CallerMmsWrite {
                name: self
                    .seed
                    .attribute(CallerSettingAttribute::LastActivation)
                    .expect("mandatory activation time"),
                value: BorrowedData::UtcTime(utc),
            },
        }
    }
    pub(super) fn preflight_activation<const N: usize>(
        &self,
        model: &CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        utc: [u8; 8],
        types: TypeLimits,
    ) -> Result<(), CallerSettingActivationError<u16>> {
        let updates = self.activation_writes::<N, u16>(model, group, &utc, types)?;
        model
            .validate_process_updates(&updates)
            .map_err(CallerSettingActivationError::Model)
    }
    /// Original typed core for explicit select/write/confirm/cancel/device polling.
    pub fn core(&self) -> &CallerSettingGroup<'slots, 'schema, 'memory> {
        &self.core
    }
    /// Original core mutation does not implicitly update the original process model on activation.
    /// Use activate_in_model for process-visible ActSG/LActTm and committed SG values.
    pub fn core_mut(&mut self) -> &mut CallerSettingGroup<'slots, 'schema, 'memory> {
        &mut self.core
    }
    /// Exact last supplied successful IEC UTC activation time, including quality.
    pub const fn activation_time(&self) -> [u8; 8] {
        self.activation
    }
    /// Preflight every active SG value plus ActSG/LActTm before invoking the application, then
    /// atomically publish them through the original model. N must equal bindings.len()+2 and
    /// bounds temporary assignment metadata at compile time; no hidden unbounded stack/heap.
    /// No callback or codec failure is possible after successful actuation. This explicit process
    /// commit does not automatically publish report/history events; use coordinated paths later.
    /// # Errors
    /// Different original model, wrong N, complete candidate capacity/schema or handler refusal.
    /// # Panics
    /// Only if immutable original model/value invariants contradict complete preflight.
    pub fn activate_in_model<const N: usize, H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        handler: &mut H,
    ) -> Result<(), CallerSettingActivationError<H::Error>> {
        use CallerSettingActivationError as E;
        let writes = self.activation_writes::<N, H::Error>(model, group, &utc, types)?;
        model.validate_process_updates(&writes).map_err(E::Model)?;
        let values = self
            .core
            .committed(group)
            .expect("original group validated");
        // The application receives only immutable values. Original model and storage stay
        // exclusively borrowed, so successful preflight remains valid across admission.
        handler
            .activate(group, values)
            .map_err(|error| E::Core(CallerSettingGroupError::Application(error)))?;
        model
            .update_process_atomic(&writes)
            .expect("complete original model preflight");
        self.core.publish_activation(group, now);
        self.activation = utc;
        Ok(())
    }
}
