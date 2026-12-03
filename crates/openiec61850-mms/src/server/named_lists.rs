//! Association-isolated named-list definitions retained in caller byte slots.
use crate::variable_access::{
    self, BorrowedDeleteNamedVariableListRequest, BorrowedNamedVariableList,
    BorrowedNamedVariableListAttributes, DeleteNamedVariableListResponse, DeleteScope, ObjectName,
    VariableAccessError, VariableAccessLimits,
};
mod management;
pub use management::*;
mod batch;
mod identity;
pub use batch::*;
mod prepared;
pub use identity::*;
/// One independent caller buffer and retained definition metadata.
#[derive(Debug)]
pub struct CallerNamedListSlot<'memory> {
    bytes: &'memory mut [u8],
    length: usize,
    owner: Option<u64>,
    deletable: bool,
    members: usize,
    generation: u64,
}
impl<'memory> CallerNamedListSlot<'memory> {
    /// Start empty without clearing application bytes. Opaque association identity has no reserved value.
    pub const fn new(bytes: &'memory mut [u8]) -> Self {
        Self {
            bytes,
            length: 0,
            owner: None,
            deletable: false,
            members: 0,
            generation: 0,
        }
    }
    /// Available definition bytes.
    pub const fn capacity(&self) -> usize {
        self.bytes.len()
    }
    /// Recover original bytes and retained used prefix; no zeroing or standalone metadata resume.
    pub fn into_storage(self) -> (&'memory mut [u8], usize) {
        (self.bytes, self.length)
    }
    fn clear(&mut self) {
        self.length = 0;
        self.owner = None;
        self.deletable = false;
        self.members = 0;
    }
}
/// Explicit whole-registry and definition quotas.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerNamedListLimits {
    /// Maximum active definitions across all slots.
    pub max_lists: usize,
    /// Maximum association-specific definitions for one opaque association ID.
    pub max_per_association: usize,
    /// Maximum members across all retained definitions.
    pub max_total_members: usize,
    /// Maximum complete retained definition bytes in one slot.
    pub max_definition_bytes: usize,
    /// Member/name and AlternateAccess limits.
    pub definitions: VariableAccessLimits,
}
impl Default for CallerNamedListLimits {
    fn default() -> Self {
        Self {
            max_lists: 1024,
            max_per_association: 128,
            max_total_members: 65_536,
            max_definition_bytes: 65_536,
            definitions: VariableAccessLimits::default(),
        }
    }
}
/// One validated retained definition borrowing its slot until the next mutable registry call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerNamedList<'a> {
    /// Independent name/member/AlternateAccess storage, unrelated to the original receive buffer.
    pub definition: BorrowedNamedVariableList<'a>,
    /// Opaque owner for association-specific names; None for VMD/domain names.
    pub owner: Option<u64>,
    /// Local deletion policy.
    pub deletable: bool,
}
impl<'a> CallerNamedList<'a> {
    /// Borrow attributes directly for the common GetNamedVariableListAttributes encoder.
    pub const fn attributes(self) -> BorrowedNamedVariableListAttributes<'a> {
        BorrowedNamedVariableListAttributes {
            deletable: self.deletable,
            variables: self.definition.variables,
        }
    }
}
// Delegated batch authorization runs only after the model's complete preflight.
struct NamedAccessPolicy<'a, 'policy, P> {
    list: CallerNamedList<'a>,
    association: u64,
    policy: &'policy mut P,
}
impl<P: super::CallerMmsAccessPolicy> super::CallerMmsAccessPolicy
    for NamedAccessPolicy<'_, '_, P>
{
    fn authorize_batch(&mut self, request: super::CallerMmsAccessBatch<'_>) -> bool {
        self.policy
            .authorize_named_list(super::CallerMmsNamedListAccess {
                operation: request.operation,
                name: self.list.definition.name,
                association: self.association,
                owner: self.list.owner,
                variables: self.list.definition.variables,
            })
            && self.policy.authorize_batch(request)
    }
    fn authorize_member(&mut self, request: super::CallerMmsAccessRequest<'_>) -> bool {
        self.policy.authorize_member(request)
    }
}
/// Registration, ownership, visibility or storage failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerNamedListError {
    /// Shared name/member/selection codec failure.
    Codec(VariableAccessError),
    /// Model binding or member/value access failed.
    Model(super::CallerMmsModelError),
    /// Atomic model/journal staging or admission failed.
    LoggedWrite(super::CallerMmsLoggedWriteError),
    /// Association names require an owner; VMD/domain names must not have one.
    InvalidOwner,
    /// A visible exact scoped name already exists.
    AlreadyExists,
    /// No exact name is visible to this association.
    NotFound,
    /// The local deletion policy denies removal.
    NotDeletable,
    /// Scope, explicit names and domain do not form a supported local deletion selection.
    InvalidDeleteSelection,
    /// A configured registry quota is exceeded.
    Limit {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        maximum: usize,
    },
    /// No unused caller slot has enough bytes for the complete definition.
    Storage {
        /// Complete required capacity for one slot.
        required: usize,
    },
    /// Retained slot metadata differs from its complete decoded definition.
    InvalidMetadata,
    /// Protected management request denied as a whole or at a matched deletion position.
    AccessDenied {
        /// Matched definition position, absent for aggregate Define/Delete denial.
        index: Option<usize>,
    },
}
impl core::fmt::Display for CallerNamedListError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Codec(e) => e.fmt(f),
            Self::Model(e) => e.fmt(f),
            Self::LoggedWrite(e) => e.fmt(f),
            Self::InvalidOwner => f.write_str("named-list owner does not match name scope"),
            Self::AlreadyExists => f.write_str("named list already exists"),
            Self::NotFound => f.write_str("named list is not visible"),
            Self::NotDeletable => f.write_str("named list is not deletable"),
            Self::InvalidDeleteSelection => f.write_str("invalid named-list deletion selection"),
            Self::Limit { resource, maximum } => {
                write!(f, "named-list {resource} exceeds {maximum}")
            }
            Self::Storage { required } => write!(f, "named-list slot requires {required} bytes"),
            Self::InvalidMetadata => f.write_str("invalid retained named-list metadata"),
            Self::AccessDenied { index: None } => {
                f.write_str("named-list management access denied")
            }
            Self::AccessDenied { index: Some(index) } => {
                write!(f, "named-list deletion match {index} access denied")
            }
        }
    }
}
impl core::error::Error for CallerNamedListError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Codec(e) => Some(e),
            Self::Model(e) => Some(e),
            Self::LoggedWrite(e) => Some(e),
            _ => None,
        }
    }
}
impl From<VariableAccessError> for CallerNamedListError {
    fn from(e: VariableAccessError) -> Self {
        Self::Codec(e)
    }
}
/// Caller-owned named-list registry with explicit association visibility and no allocation.
/// ```
/// use openiec61850_mms::{server::*, variable_access::*};
/// let mut bytes = [0; 128];
/// let mut slots = [CallerNamedListSlot::new(&mut bytes)];
/// let mut registry = CallerNamedListRegistry::attach(&mut slots, CallerNamedListLimits::default()).unwrap();
/// let members = [ObjectName::VmdSpecific(b"measurement")];
/// let name = ObjectName::AssociationSpecific(b"samples");
/// registry.define(BorrowedNamedVariableList {
///     name, variables: BorrowedVariables::from_names(&members),
/// }, Some(7), true)?;
/// assert!(registry.get(name, 8)?.is_none());
/// assert_eq!(registry.get(name, 7)?.unwrap().definition.variables.len(), 1);
/// assert_eq!(registry.clear_association(7), 1);
/// # Ok::<(), CallerNamedListError>(())
/// ```
#[derive(Debug)]
pub struct CallerNamedListRegistry<'slots, 'memory> {
    slots: &'slots mut [CallerNamedListSlot<'memory>],
    limits: CallerNamedListLimits,
    namespace: Option<u64>,
}
fn owner_valid(name: ObjectName<'_>, owner: Option<u64>) -> bool {
    matches!(name, ObjectName::AssociationSpecific(_)) == owner.is_some()
}
fn quota(count: usize, maximum: usize, resource: &'static str) -> Result<(), CallerNamedListError> {
    if count > maximum {
        Err(CallerNamedListError::Limit { resource, maximum })
    } else {
        Ok(())
    }
}
fn view<'a>(
    slot: &'a CallerNamedListSlot<'_>,
    limits: CallerNamedListLimits,
) -> Result<Option<CallerNamedList<'a>>, CallerNamedListError> {
    if slot.length == 0 {
        return Ok(None);
    }
    if slot.generation == 0 {
        return Err(CallerNamedListError::InvalidMetadata);
    }
    quota(slot.length, limits.max_definition_bytes, "definition bytes")?;
    let bytes = slot
        .bytes
        .get(..slot.length)
        .ok_or(CallerNamedListError::InvalidMetadata)?;
    let definition = variable_access::decode_define_named_variable_list_request_borrowed(
        bytes,
        limits.definitions,
    )?
    .1;
    if !owner_valid(definition.name, slot.owner) || definition.variables.len() != slot.members {
        return Err(CallerNamedListError::InvalidMetadata);
    }
    Ok(Some(CallerNamedList {
        definition,
        owner: slot.owner,
        deletable: slot.deletable,
    }))
}
impl<'slots, 'memory> CallerNamedListRegistry<'slots, 'memory> {
    /// Attach fresh or previously detached slots after validating all retained definitions/quotas.
    /// Nothing is changed, including inactive byte buffers; failed attachment returns original slots.
    /// # Errors
    /// Invalid retained definitions/ownership/metadata, duplicates or exceeded quotas.
    pub fn attach(
        slots: &'slots mut [CallerNamedListSlot<'memory>],
        limits: CallerNamedListLimits,
    ) -> Result<Self, CallerNamedListAttachError<'slots, 'memory>> {
        if let Err(error) = validate_slots(slots, limits) {
            return Err(CallerNamedListAttachError { slots, error });
        }
        Ok(Self {
            slots,
            limits,
            namespace: None,
        })
    }
    pub(crate) fn storage_slots(&self) -> usize {
        self.slots.len()
    }
    /// Active definitions, including other associations' definitions.
    pub fn len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.length != 0).count()
    }
    /// Whether no definition is active.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Total registered members across all associations/static definitions.
    pub fn total_members(&self) -> usize {
        self.slots.iter().map(|slot| slot.members).sum()
    }
    /// Administrative inspection of an application slot, without peer visibility filtering.
    /// Preserve physical slot order; peer service handlers should use get/visible instead.
    /// # Errors
    /// Retained codec/metadata failure; attach and mutations maintain these invariants.
    pub fn definition_at(
        &self,
        index: usize,
    ) -> Result<Option<CallerNamedList<'_>>, CallerNamedListError> {
        match self.slots.get(index) {
            Some(slot) => view(slot, self.limits),
            None => Ok(None),
        }
    }
    /// Traverse active definitions visible to a trusted application association identity.
    /// No automatic object-scope filtering or association authentication is installed.
    pub fn visible(
        &self,
        association: u64,
    ) -> impl Iterator<Item = Result<CallerNamedList<'_>, CallerNamedListError>> + '_ {
        self.slots
            .iter()
            .filter(move |slot| {
                slot.length != 0 && slot.owner.is_none_or(|owner| owner == association)
            })
            .map(|slot| {
                view(slot, self.limits)
                    .and_then(|value| value.ok_or(CallerNamedListError::InvalidMetadata))
            })
    }
    fn locate(
        &self,
        name: ObjectName<'_>,
        association: u64,
    ) -> Result<Option<usize>, CallerNamedListError> {
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.owner.is_some_and(|owner| owner != association) {
                continue;
            }
            if let Some(list) = view(slot, self.limits)?
                && list.definition.name == name
            {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }
    /// Resolve an exact name visible to this association; global VMD/domain lists remain visible.
    /// # Errors
    /// Retained codec/metadata failure.
    pub fn get(
        &self,
        name: ObjectName<'_>,
        association: u64,
    ) -> Result<Option<CallerNamedList<'_>>, CallerNamedListError> {
        match self.locate(name, association)? {
            Some(index) => self.definition_at(index),
            None => Ok(None),
        }
    }
    /// Resolve every member and supported read selection against the current model before retaining a definition.
    /// Read-only and selected members can be bound; each Write still enforces original peer
    /// permissions and the declared selected-write profile.
    /// # Errors
    /// Missing/invalid/selected model members or the complete define/ownership/storage preflight.
    pub fn define_bound(
        &mut self,
        model: &super::CallerMmsModel<'_, '_, '_, '_>,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
        deletable: bool,
    ) -> Result<usize, CallerNamedListError> {
        model
            .validate_members(definition.variables)
            .map_err(CallerNamedListError::Model)?;
        self.define(definition, owner, deletable)
    }
    /// Bind a definition using projected response validation, including bounded range continuations.
    /// Branch Structure interpretation requires explicit provisional opt-in in the supplied limits.
    /// These limits apply to this operation; they are not stored as an authorization/response policy.
    /// # Errors
    /// Full projection validation with invoke ID zero, then complete define/storage preflight.
    pub fn define_projected_bound(
        &mut self,
        model: &super::CallerMmsModel<'_, '_, '_, '_>,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
        deletable: bool,
        limits: super::CallerMmsReadLimits,
    ) -> Result<usize, CallerNamedListError> {
        model
            .measure_read_response(0, definition.variables, limits)
            .map_err(CallerNamedListError::Model)?;
        self.define(definition, owner, deletable)
    }
    /// Encode a visible list's projected Read response directly into caller bytes without result arrays.
    /// Range continuations and opt-in branch Structure results use model output/work limits.
    /// Every Result failure preserves the whole output and all retained model/definition bytes.
    /// # Errors
    /// Missing/invisible list or complete model projection/response preflight and output capacity.
    pub fn encode_named_read_response_into(
        &self,
        model: &super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        invoke_id: u32,
        limits: super::CallerMmsReadLimits,
        output: &mut [u8],
    ) -> Result<usize, CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .encode_read_response_into(invoke_id, list.definition.variables, limits, output)
            .map_err(CallerNamedListError::Model)
    }
    /// Preflight a visible list's projected Read, then require list, batch and member permission.
    /// Invalid projection or insufficient output fails before policy callbacks. Denial preserves
    /// output/model/list bytes; callback effects are not rolled back. Association visibility is
    /// not authentication: bind trusted association evidence in the policy implementation.
    /// # Errors
    /// Invisible/missing list, model/output preflight or aggregate/indexed access denial.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit caller model, visibility, limits, policy and output"
    )]
    pub fn encode_named_read_response_authorized_into(
        &self,
        model: &super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        invoke_id: u32,
        limits: super::CallerMmsReadLimits,
        policy: &mut impl super::CallerMmsAccessPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerNamedListError> {
        self.encode_named_read_response_authorized_fields(
            model,
            name,
            association,
            invoke_id,
            limits,
            None,
            policy,
            output,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit model, association, response profiles, policy and output"
    )]
    pub(crate) fn encode_named_read_response_authorized_fields(
        &self,
        model: &super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        invoke_id: u32,
        limits: super::CallerMmsReadLimits,
        specification_limits: Option<VariableAccessLimits>,
        policy: &mut impl super::CallerMmsAccessPolicy,
        output: &mut [u8],
    ) -> Result<usize, CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .encode_read_response_authorized_fields(
                invoke_id,
                list.definition.variables,
                limits,
                specification_limits,
                &mut NamedAccessPolicy {
                    list,
                    association,
                    policy,
                },
                output,
            )
            .map_err(CallerNamedListError::Model)
    }
    /// Read an exact visible named list into caller elements borrowing only the model values.
    /// Deleting the definition cannot invalidate those retained model-value views.
    /// # Errors
    /// Invisible/missing list, codec/model binding, member quota or caller element capacity.
    pub fn read_named_into<'model>(
        &self,
        model: &'model super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        output: &mut [crate::variable_access::BorrowedAccessResult<'model>],
    ) -> Result<usize, CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .read_into(list.definition.variables, output)
            .map_err(CallerNamedListError::Model)
    }
    /// Write an exact visible named list using the explicit local atomic whole-value policy.
    /// No temporary assignment array or allocation is required; this is not MMS Write atomicity.
    /// # Errors
    /// Invisible/missing list, member/value cardinality/selection, local read-only/schema/storage policy.
    pub fn write_named_atomic(
        &self,
        model: &mut super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        values: crate::data::BorrowedDataValues<'_>,
    ) -> Result<(), CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .write_variables_atomic(list.definition.variables, values)
            .map_err(CallerNamedListError::Model)
    }
    /// Apply a visible list's whole-object, path or range writes in caller scratch.
    /// Complete candidates are validated before model mutation; scratch may change on failure.
    /// Repeated parents require disjoint-selection opt-in; branch writes have a separate opt-in.
    /// # Errors
    /// Invisible/missing list or full model staged-write preflight; all retained model/list bytes survive.
    pub fn write_named_selected_atomic(
        &self,
        model: &mut super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        values: crate::data::BorrowedDataValues<'_>,
        limits: super::CallerMmsWriteLimits,
        scratch: &mut [super::CallerMmsWriteBuffer<'_>],
    ) -> Result<(), CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .write_selected_atomic(list.definition.variables, values, limits, scratch)
            .map_err(CallerNamedListError::Model)
    }
    /// Stage all visible-list candidates, require list/batch/member permission, then publish.
    /// Every Result failure preserves retained model/list bytes. Scratch and policy effects may
    /// change. This is the explicit local atomic transaction, not normative MMS Write atomicity.
    /// Preflight wire success-response capacity in the server before invoking this operation.
    /// # Errors
    /// Invisible/missing list, complete candidate preflight or aggregate/indexed access denial.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit caller model, visibility, values, scratch, limits and policy"
    )]
    pub fn write_named_selected_authorized_atomic(
        &self,
        model: &mut super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        values: crate::data::BorrowedDataValues<'_>,
        limits: super::CallerMmsWriteLimits,
        scratch: &mut [super::CallerMmsWriteBuffer<'_>],
        policy: &mut impl super::CallerMmsAccessPolicy,
    ) -> Result<(), CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .write_selected_authorized_atomic(
                list.definition.variables,
                values,
                limits,
                scratch,
                &mut NamedAccessPolicy {
                    list,
                    association,
                    policy,
                },
            )
            .map_err(CallerNamedListError::Model)
    }
    /// Stage a visible named-list Write, authorize it and publish model/journal together.
    /// One unique journal tag per original member records its complete final parent candidate.
    /// Failed visibility, staging, permission or journal admission preserves both stores.
    /// Preflight the complete positive/negative wire replies before calling from a server.
    /// # Errors
    /// Invisible/missing definition or full model/policy/journal preflight failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent caller model, registry visibility, workspace, journal and per-request policy retain their lifetimes"
    )]
    pub fn write_named_selected_logged_authorized_atomic(
        &self,
        model: &mut super::CallerMmsModel<'_, '_, '_, '_>,
        name: ObjectName<'_>,
        association: u64,
        values: crate::data::BorrowedDataValues<'_>,
        limits: super::CallerMmsWriteLimits,
        scratch: &mut [super::CallerMmsWriteBuffer<'_>],
        journal: &mut crate::journal::CallerJournalStore<'_, '_, '_>,
        record: super::CallerMmsJournalRecord<'_>,
        policy: &mut impl super::CallerMmsAccessPolicy,
    ) -> Result<(), CallerNamedListError> {
        let list = self
            .get(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        model
            .write_selected_logged_authorized_atomic(
                list.definition.variables,
                values,
                limits,
                scratch,
                journal,
                record,
                &mut NamedAccessPolicy {
                    list,
                    association,
                    policy,
                },
            )
            .map_err(CallerNamedListError::LoggedWrite)
    }
    /// Retain a definition independently of receive storage; success preserves the unused slot tail.
    /// Select the first unused slot large enough, without eviction, compaction or hidden allocation.
    /// Every Result failure preserves all bytes and metadata across all slots.
    /// # Errors
    /// Ownership/duplicate/definition validation, registry quotas or insufficient unused storage.
    pub fn define(
        &mut self,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
        deletable: bool,
    ) -> Result<usize, CallerNamedListError> {
        let index = self.prepare_define(definition, owner)?;
        self.commit_define(index, definition, owner, deletable)
    }
    fn prepare_define(
        &self,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
    ) -> Result<usize, CallerNamedListError> {
        let required = self.definition_size(definition, owner)?;
        self.prepare_define_slot(definition, owner, required)
    }
    fn definition_size(
        &self,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
    ) -> Result<usize, CallerNamedListError> {
        if !owner_valid(definition.name, owner) {
            return Err(CallerNamedListError::InvalidOwner);
        }
        let encode = |writer: &mut crate::writer::Writer<'_>| {
            variable_access::named_lists::encode_define(
                0,
                definition,
                self.limits.definitions,
                writer,
            )
        };
        let required = crate::writer::measured(encode)?;
        quota(
            required,
            self.limits.max_definition_bytes,
            "definition bytes",
        )?;
        Ok(required)
    }
    fn prepare_define_slot(
        &self,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
        required: usize,
    ) -> Result<usize, CallerNamedListError> {
        if self.locate(definition.name, owner.unwrap_or(0))?.is_some() {
            return Err(CallerNamedListError::AlreadyExists);
        }
        quota(self.len().saturating_add(1), self.limits.max_lists, "lists")?;
        let total = self
            .total_members()
            .checked_add(definition.variables.len())
            .ok_or(CallerNamedListError::Limit {
                resource: "total members",
                maximum: self.limits.max_total_members,
            })?;
        quota(total, self.limits.max_total_members, "total members")?;
        if let Some(owner) = owner {
            let count = self
                .slots
                .iter()
                .filter(|slot| slot.length != 0 && slot.owner == Some(owner))
                .count();
            quota(
                count.saturating_add(1),
                self.limits.max_per_association,
                "association lists",
            )?;
        }
        let index = self
            .slots
            .iter()
            .position(|slot| {
                slot.length == 0 && slot.generation != u64::MAX && slot.capacity() >= required
            })
            .ok_or(CallerNamedListError::Storage { required })?;
        Ok(index)
    }
    fn commit_define(
        &mut self,
        index: usize,
        definition: BorrowedNamedVariableList<'_>,
        owner: Option<u64>,
        deletable: bool,
    ) -> Result<usize, CallerNamedListError> {
        let slot = &mut self.slots[index];
        let generation = slot
            .generation
            .checked_add(1)
            .ok_or(CallerNamedListError::InvalidMetadata)?;
        let length = variable_access::encode_define_named_variable_list_request_into(
            0,
            definition,
            self.limits.definitions,
            slot.bytes,
        )?;
        slot.length = length;
        slot.generation = generation;
        slot.owner = owner;
        slot.deletable = deletable;
        slot.members = definition.variables.len();
        Ok(index)
    }
    /// Preflight a bounded local Delete selection and response counters without changing storage.
    /// Specific names match each visible definition once, ignoring missing/duplicate names.
    /// Association selects only this owner's lists; Domain/VMD select their exact global scope.
    /// Protected definitions count as matched but are retained. Domain requires a domain identifier;
    /// other scopes reject it, and broad scopes reject explicit names. Authorization is external.
    /// # Errors
    /// Complete codec/quota validation, unsupported field combination, retained metadata or counter overflow.
    pub fn preview_delete(
        &self,
        request: BorrowedDeleteNamedVariableListRequest<'_>,
        association: u64,
    ) -> Result<DeleteNamedVariableListResponse, CallerNamedListError> {
        crate::writer::measured(|writer| {
            variable_access::named_lists::encode_delete(0, request, self.limits.definitions, writer)
        })?;
        let valid = match request.scope {
            DeleteScope::Specific => request.domain.is_none(),
            DeleteScope::Domain => request.names.is_empty() && request.domain.is_some(),
            DeleteScope::Association | DeleteScope::Vmd => {
                request.names.is_empty() && request.domain.is_none()
            }
        };
        if !valid {
            return Err(CallerNamedListError::InvalidDeleteSelection);
        }
        let mut response = DeleteNamedVariableListResponse {
            number_matched: 0,
            number_deleted: 0,
        };
        for slot in &*self.slots {
            if let Some(list) = view(slot, self.limits)?
                && delete_matches(list, request, association)
            {
                response.number_matched =
                    response
                        .number_matched
                        .checked_add(1)
                        .ok_or(CallerNamedListError::Limit {
                            resource: "delete response counters",
                            maximum: u32::MAX as usize,
                        })?;
                if list.deletable {
                    response.number_deleted += 1;
                }
            }
        }
        Ok(response)
    }
    /// Apply the explicit local Delete policy after full preflight; only metadata is cleared.
    /// Every Result failure preserves all slots/bytes. Preflight response capacity before calling
    /// this from a wire handler. No hooks run between validation and commit; authorization is external.
    /// # Errors
    /// Same complete preflight failures as preview_delete.
    /// # Panics
    /// Only if validated retained slot invariants change internally during deterministic commit.
    pub fn delete(
        &mut self,
        request: BorrowedDeleteNamedVariableListRequest<'_>,
        association: u64,
    ) -> Result<DeleteNamedVariableListResponse, CallerNamedListError> {
        let response = self.preview_delete(request, association)?;
        self.commit_delete(request, association);
        Ok(response)
    }
    fn commit_delete(
        &mut self,
        request: BorrowedDeleteNamedVariableListRequest<'_>,
        association: u64,
    ) {
        for slot in &mut *self.slots {
            if let Some(list) = view(slot, self.limits).expect("preflighted retained named list")
                && list.deletable
                && delete_matches(list, request, association)
            {
                slot.clear();
            }
        }
    }
    /// Remove one exact visible list only when its local deletion flag permits it.
    /// Buffer bytes are retained; definitions of other associations cannot be removed.
    /// # Errors
    /// Not found/deletable or retained codec/metadata failure; nothing changes on failure.
    pub fn remove(
        &mut self,
        name: ObjectName<'_>,
        association: u64,
    ) -> Result<(), CallerNamedListError> {
        let index = self
            .locate(name, association)?
            .ok_or(CallerNamedListError::NotFound)?;
        if !self.slots[index].deletable {
            return Err(CallerNamedListError::NotDeletable);
        }
        self.slots[index].clear();
        Ok(())
    }
    /// Explicit association teardown clears only its owned metadata, including non-deletable lists.
    /// No buffer bytes are scrubbed, callbacks invoked or wire cleanup performed.
    pub fn clear_association(&mut self, association: u64) -> usize {
        let mut count = 0;
        for slot in &mut *self.slots {
            if slot.length != 0 && slot.owner == Some(association) {
                slot.clear();
                count += 1;
            }
        }
        count
    }
    /// Reclaim slots with retained metadata for explicit validated reattachment; no implicit cleanup.
    pub fn into_slots(self) -> &'slots mut [CallerNamedListSlot<'memory>] {
        self.slots
    }
}
fn delete_matches(
    list: CallerNamedList<'_>,
    request: BorrowedDeleteNamedVariableListRequest<'_>,
    association: u64,
) -> bool {
    if list.owner.is_some_and(|owner| owner != association) {
        return false;
    }
    match (request.scope, list.definition.name) {
        (DeleteScope::Specific, name) => request.names.iter().any(|target| target == name),
        (DeleteScope::Association, ObjectName::AssociationSpecific(_))
        | (DeleteScope::Vmd, ObjectName::VmdSpecific(_)) => true,
        (DeleteScope::Domain, ObjectName::DomainSpecific { domain_id, .. }) => {
            request.domain == Some(domain_id)
        }
        _ => false,
    }
}
fn validate_slots(
    slots: &[CallerNamedListSlot<'_>],
    limits: CallerNamedListLimits,
) -> Result<(), CallerNamedListError> {
    let mut active: usize = 0;
    let mut members: usize = 0;
    for (index, slot) in slots.iter().enumerate() {
        let Some(list) = view(slot, limits)? else {
            continue;
        };
        active += 1;
        quota(active, limits.max_lists, "lists")?;
        members = members
            .checked_add(slot.members)
            .ok_or(CallerNamedListError::Limit {
                resource: "total members",
                maximum: limits.max_total_members,
            })?;
        quota(members, limits.max_total_members, "total members")?;
        let mut owned: usize = 0;
        for previous in &slots[..index] {
            if previous.owner != slot.owner {
                continue;
            }
            if let Some(other) = view(previous, limits)? {
                if other.definition.name == list.definition.name {
                    return Err(CallerNamedListError::AlreadyExists);
                }
                owned += 1;
            }
        }
        if slot.owner.is_some() {
            quota(
                owned.saturating_add(1),
                limits.max_per_association,
                "association lists",
            )?;
        }
    }
    Ok(())
}
/// Failed attachment preserving all caller slots and their bytes/metadata.
#[derive(Debug)]
pub struct CallerNamedListAttachError<'slots, 'memory> {
    slots: &'slots mut [CallerNamedListSlot<'memory>],
    error: CallerNamedListError,
}
impl<'slots, 'memory> CallerNamedListAttachError<'slots, 'memory> {
    /// Original validation error.
    pub const fn error(&self) -> &CallerNamedListError {
        &self.error
    }
    /// Recover original slots and error without discarding retained definitions.
    pub fn into_parts(
        self,
    ) -> (
        &'slots mut [CallerNamedListSlot<'memory>],
        CallerNamedListError,
    ) {
        (self.slots, self.error)
    }
}
impl core::fmt::Display for CallerNamedListAttachError<'_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.error.fmt(f)
    }
}
impl core::error::Error for CallerNamedListAttachError<'_, '_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}
