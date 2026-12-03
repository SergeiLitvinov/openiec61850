//! Bounded named model storage and explicit local batch transactions in caller memory.
use super::{CallerMmsValue, CallerMmsValueError};
use crate::{
    data::BorrowedData,
    variable_access::{ObjectName, VariableAccessError, VariableAccessLimits},
};
mod access;
mod publication;
pub use publication::{
    CallerMmsDetachedService, CallerMmsModelConsumer, CallerMmsModelPublicationError,
    CallerMmsModelVersion,
};
mod selection;
pub use access::{
    CallerMmsAccessBatch, CallerMmsAccessOperation, CallerMmsAccessPolicy, CallerMmsAccessRequest,
    CallerMmsDenyAll, CallerMmsNamedListAccess,
};
pub use selection::CallerMmsSelectionFailure;
mod projected;
pub use projected::CallerMmsReadLimits;
pub(in crate::server) use projected::encode_projection_into as encode_value_projection;
mod snapshot_reports;
pub use snapshot_reports::{
    CallerMmsSnapshotMember, CallerMmsSnapshotPublication, CallerMmsSnapshotReportError,
    CallerMmsSnapshotReportPlan,
};
mod selected_write;
pub use selected_write::{
    CallerMmsCandidatePublication, CallerMmsCandidateReportError, CallerMmsCandidateReportPlan,
    CallerMmsEventBinding, CallerMmsEventError, CallerMmsEventTrigger, CallerMmsEventWorkspace,
    CallerMmsJournalRecord, CallerMmsLoggedWriteError, CallerMmsPreparedWrite,
    CallerMmsPublicationError, CallerMmsReportMemberMapping, CallerMmsReportPublication,
    CallerMmsWriteBuffer, CallerMmsWriteLimits,
};
/// Application row owning a value buffer and borrowing an immutable MMS name/schema.
#[derive(Debug)]
pub struct CallerMmsVariable<'name, 'schema, 'memory> {
    name: ObjectName<'name>,
    value: CallerMmsValue<'schema, 'memory>,
    writable: bool,
}
impl<'name, 'schema, 'memory> CallerMmsVariable<'name, 'schema, 'memory> {
    /// Configure one row; model attachment validates the complete name and uniqueness.
    pub const fn new(
        name: ObjectName<'name>,
        value: CallerMmsValue<'schema, 'memory>,
        writable: bool,
    ) -> Self {
        Self {
            name,
            value,
            writable,
        }
    }
    /// Recover name, original value owner and local writable flag after model detachment.
    pub fn into_parts(self) -> (ObjectName<'name>, CallerMmsValue<'schema, 'memory>, bool) {
        (self.name, self.value, self.writable)
    }
}
/// Independent model registration and application batch bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsModelLimits {
    /// Maximum registered variables.
    pub max_variables: usize,
    /// Maximum name component bytes.
    pub max_identifier_length: usize,
    /// Maximum members in one read or model-bound list definition.
    pub max_read_items: usize,
    /// Maximum AlternateAccess path depth for model binding and execution.
    pub max_alternate_access_depth: usize,
    /// Maximum values in one explicit local atomic batch.
    pub max_write_items: usize,
}
impl Default for CallerMmsModelLimits {
    fn default() -> Self {
        Self {
            max_variables: 1024,
            max_identifier_length: 256,
            max_read_items: 1024,
            max_alternate_access_depth: 32,
            max_write_items: 1024,
        }
    }
}
/// One application batch assignment; storage and nested Data containers remain caller-owned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallerMmsWrite<'a> {
    /// Complete target name, with scope preserved.
    pub name: ObjectName<'a>,
    /// Entire target value; AlternateAccess is not implied.
    pub value: BorrowedData<'a>,
}
/// Model registration, name resolution or local transaction failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CallerMmsModelError {
    /// Application policy denied the aggregate operation or one member.
    AccessDenied {
        /// Denied member, or None for the aggregate operation.
        index: Option<usize>,
    },
    /// Invalid registered object name.
    Name(VariableAccessError),
    /// Shared variable-specification validation failure.
    Specification(VariableAccessError),
    /// Encoded projected response validation or output capacity failure.
    Response(VariableAccessError),
    /// Experimental branch names must be unique within one member.
    DuplicateBranchName {
        /// Member position.
        index: usize,
        /// First branch position.
        first: usize,
        /// Repeated branch position.
        second: usize,
    },
    /// Experimental branch targets intersect, including ancestor/descendant selections.
    OverlappingBranches {
        /// Member position.
        index: usize,
        /// First branch position.
        first: usize,
        /// Conflicting branch position.
        second: usize,
    },
    /// The second caller buffer cannot hold a complete intermediate branch candidate.
    BranchStorage {
        /// Member position.
        index: usize,
        /// Required bytes.
        required: usize,
    },
    /// Caller result storage has fewer elements than the complete validated request.
    ResultStorage {
        /// Complete required element count.
        required: usize,
    },
    /// Caller staging storage has fewer independent candidate buffers than the complete write batch.
    WriteStorage {
        /// Required buffer slots.
        required: usize,
    },
    /// The requested operation does not support this member's selection profile.
    UnsupportedSelection(usize),
    /// A valid single-result selection cannot resolve against the current model value/schema.
    Selection {
        /// Failed member position.
        index: usize,
        /// Failed path step, starting at zero.
        step: usize,
        /// Concrete model/schema failure.
        reason: CallerMmsSelectionFailure,
    },
    /// Member/value cardinality differs.
    ValueCount {
        /// Required values.
        expected: usize,
        /// Supplied values.
        actual: usize,
    },
    /// A selected range or experimental branch Structure has the wrong replacement count.
    ReplacementCount {
        /// Failed member position.
        index: usize,
        /// Failed path step; zero for the experimental branch Structure.
        step: usize,
        /// Required replacement element count.
        expected: usize,
        /// Supplied replacement element count.
        actual: usize,
    },
    /// Registered rows or submitted writes exceed a caller limit.
    Limit {
        /// Limited resource.
        resource: &'static str,
        /// Configured maximum.
        maximum: usize,
    },
    /// Duplicate registered name or duplicate target in an atomic batch.
    Duplicate {
        /// First row/assignment index.
        first: usize,
        /// Duplicate row/assignment index.
        second: usize,
    },
    /// No object exists for this assignment.
    UnknownObject(usize),
    /// Target is locally configured read-only; association authorization remains separate.
    ReadOnly(usize),
    /// One assignment failed schema/Data/storage preflight.
    Value {
        /// Failing assignment index.
        index: usize,
        /// Detailed validation or storage failure.
        error: CallerMmsValueError,
    },
}
impl core::fmt::Display for CallerMmsModelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::AccessDenied { index } => write!(f, "caller model access denied at {index:?}"),
            Self::Name(e) | Self::Specification(e) | Self::Response(e) => e.fmt(f),
            Self::DuplicateBranchName {
                index,
                first,
                second,
            } => {
                write!(
                    f,
                    "model member {index} branch {second} duplicates name of branch {first}"
                )
            }
            Self::OverlappingBranches {
                index,
                first,
                second,
            } => write!(
                f,
                "model member {index} branches {first} and {second} overlap"
            ),
            Self::BranchStorage { index, required } => write!(
                f,
                "model member {index} branch scratch requires {required} bytes"
            ),
            Self::ResultStorage { required } => {
                write!(f, "model result storage requires {required} elements")
            }
            Self::WriteStorage { required } => {
                write!(
                    f,
                    "model write preparation requires {required} buffer slots"
                )
            }
            Self::UnsupportedSelection(index) => write!(
                f,
                "model member {index} requires unsupported selection execution"
            ),
            Self::Selection {
                index,
                step,
                reason,
            } => {
                write!(f, "model member {index} selection step {step}: {reason:?}")
            }
            Self::ValueCount { expected, actual } => {
                write!(f, "model received {actual} values, expected {expected}")
            }
            Self::ReplacementCount {
                index,
                step,
                expected,
                actual,
            } => {
                write!(
                    f,
                    "model member {index} selection step {step} requires {expected} replacements, got {actual}"
                )
            }
            Self::Limit { resource, maximum } => write!(f, "model {resource} exceeds {maximum}"),
            Self::Duplicate { first, second } => {
                write!(f, "duplicate model target {second}, first {first}")
            }
            Self::UnknownObject(i) => write!(f, "unknown model object at assignment {i}"),
            Self::ReadOnly(i) => write!(f, "read-only model target at assignment {i}"),
            Self::Value { index, error } => write!(f, "model assignment {index}: {error}"),
        }
    }
}
impl core::error::Error for CallerMmsModelError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Name(e) | Self::Specification(e) | Self::Response(e) => Some(e),
            Self::Value { error, .. } => Some(error),
            _ => None,
        }
    }
}
/// Named values over an application row array; no allocator, sorting or copying is performed.
/// ```
/// use openiec61850_mms::{server::*, data::*, variable_access::{ObjectName, type_description::TypeLimits}};
/// let name = ObjectName::VmdSpecific(b"position");
/// let mut bytes = [0x83, 1, 0xff];
/// let value = CallerMmsValue::attach(&mut bytes, 3, None,
///     DataLimits::default(), TypeLimits::default()).unwrap();
/// let mut rows = [CallerMmsVariable::new(name, value, true)];
/// let mut model = CallerMmsModel::attach(&mut rows, CallerMmsModelLimits::default()).unwrap();
/// model.write_atomic(&[CallerMmsWrite { name, value: BorrowedData::Boolean(false) }])?;
/// assert_eq!(model.get(name).unwrap().encoded(), &[0x83, 1, 0]);
/// # Ok::<(), CallerMmsModelError>(())
/// ```
#[derive(Debug)]
pub struct CallerMmsModel<'rows, 'name, 'schema, 'memory> {
    rows: &'rows mut [CallerMmsVariable<'name, 'schema, 'memory>],
    limits: CallerMmsModelLimits,
    version: Option<CallerMmsModelVersion>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::server) struct ModelStorageIdentity {
    rows: *const (),
    count: usize,
    version: Option<CallerMmsModelVersion>,
}
impl ModelStorageIdentity {
    pub(in crate::server) const fn with_version(
        mut self,
        version: Option<CallerMmsModelVersion>,
    ) -> Self {
        self.version = version;
        self
    }
    pub(in crate::server) const fn version(self) -> Option<CallerMmsModelVersion> {
        self.version
    }
    pub(in crate::server) fn can_rebind_to(self, target: Self) -> bool {
        self == target
            || matches!((self.version, target.version), (Some(old), Some(new))
            if old.namespace == new.namespace && new.generation > old.generation)
    }
}
impl<'rows, 'name, 'schema, 'memory> CallerMmsModel<'rows, 'name, 'schema, 'memory> {
    /// Attach rows without changing names, order, flags, bytes or used lengths.
    /// # Errors
    /// Invalid/duplicate name or row quota; failed attachment returns original row storage.
    pub fn attach(
        rows: &'rows mut [CallerMmsVariable<'name, 'schema, 'memory>],
        limits: CallerMmsModelLimits,
    ) -> Result<Self, CallerMmsModelAttachError<'rows, 'name, 'schema, 'memory>> {
        if let Err(error) = validate_rows(rows, limits) {
            return Err(CallerMmsModelAttachError { rows, error });
        }
        Ok(Self {
            rows,
            limits,
            version: None,
        })
    }
    pub(in crate::server) fn storage_identity(&self) -> ModelStorageIdentity {
        ModelStorageIdentity {
            rows: self.rows.as_ptr().cast(),
            count: self.rows.len(),
            version: self.version,
        }
    }
    /// Number of registered rows.
    pub const fn len(&self) -> usize {
        self.rows.len()
    }
    /// Whether there are no registered variables.
    pub const fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    /// Name at application registration order; scopes and order are preserved.
    pub fn name_at(&self, index: usize) -> Option<ObjectName<'name>> {
        self.rows.get(index).map(|row| row.name)
    }
    /// Resolve an exact VMD/domain/association name without creating temporary identifiers.
    pub fn get(&self, name: ObjectName<'_>) -> Option<&CallerMmsValue<'schema, 'memory>> {
        self.rows
            .iter()
            .find(|row| row.name == name)
            .map(|row| &row.value)
    }
    /// Inspect the local writable flag; this is not association authorization.
    pub fn writable(&self, name: ObjectName<'_>) -> Option<bool> {
        self.rows
            .iter()
            .find(|row| row.name == name)
            .map(|row| row.writable)
    }
    fn validate_members_with_limit(
        &self,
        variables: crate::variable_access::BorrowedVariables<'_>,
        max_items: usize,
        allow_selection: bool,
    ) -> Result<(), CallerMmsModelError> {
        self.validate_specifications(variables, max_items)?;
        for (index, variable) in variables.iter().enumerate() {
            if !allow_selection && variable.alternate_access.is_some() {
                return Err(CallerMmsModelError::UnsupportedSelection(index));
            }
            let value = self
                .get(variable.name)
                .ok_or(CallerMmsModelError::UnknownObject(index))?;
            selection::resolve(value, variable.alternate_access, index)?;
        }
        Ok(())
    }
    fn validate_specifications(
        &self,
        variables: crate::variable_access::BorrowedVariables<'_>,
        max_items: usize,
    ) -> Result<(), CallerMmsModelError> {
        let limits = VariableAccessLimits {
            max_items,
            max_identifier_length: self.limits.max_identifier_length,
            max_alternate_access_depth: self.limits.max_alternate_access_depth,
            ..VariableAccessLimits::default()
        };
        // Use the shared complete Read request validator without producing a temporary PDU.
        let request = crate::variable_access::BorrowedReadRequest {
            specification_with_result: false,
            variables: crate::variable_access::BorrowedVariableAccess::ListOfVariables(variables),
        };
        crate::writer::measured(|writer| {
            crate::variable_access::requests::encode_read(0, request, limits, writer)
        })
        .map_err(CallerMmsModelError::Specification)?;
        Ok(())
    }
    /// Check members and supported single-result selections against the current model before binding.
    /// Members retain order and may repeat for reading; terminal ranges/AllElements borrow source arrays.
    /// Branches and continuations after a range require additional projection storage and are rejected.
    /// # Errors
    /// Read/member quota, malformed specification, selection or unknown/invalid model member.
    pub fn validate_members(
        &self,
        variables: crate::variable_access::BorrowedVariables<'_>,
    ) -> Result<(), CallerMmsModelError> {
        self.validate_members_with_limit(variables, self.limits.max_read_items, true)
    }
    /// Read all members into caller result elements after full validation and capacity preflight.
    /// Results borrow model buffers; failed calls preserve every output element and model byte.
    /// # Errors
    /// Member validation or insufficient output elements, with complete required count.
    /// # Panics
    /// Only if an internal invariant changes a validated immutable member/value during emission.
    pub fn read_into<'model>(
        &'model self,
        variables: crate::variable_access::BorrowedVariables<'_>,
        output: &mut [crate::variable_access::BorrowedAccessResult<'model>],
    ) -> Result<usize, CallerMmsModelError> {
        self.validate_members(variables)?;
        let count = variables.len();
        if output.len() < count {
            return Err(CallerMmsModelError::ResultStorage { required: count });
        }
        for (index, (target, variable)) in output.iter_mut().zip(variables.iter()).enumerate() {
            let retained = self.get(variable.name).expect("validated model member");
            let value = selection::resolve(retained, variable.alternate_access, index)
                .expect("validated immutable model selection");
            *target = crate::variable_access::BorrowedAccessResult::Success(value);
        }
        Ok(count)
    }
    /// Apply decoded whole-value member/value views using the explicit local atomic policy.
    /// Duplicate targets are rejected; no temporary assignment array or allocation is needed.
    /// # Errors
    /// Member/value count/quota, duplicate/unknown/read-only targets or value preflight failure.
    /// # Panics
    /// Only if immutable preflighted inputs or retained model invariants change during commit.
    pub fn write_variables_atomic(
        &mut self,
        variables: crate::variable_access::BorrowedVariables<'_>,
        values: crate::data::BorrowedDataValues<'_>,
    ) -> Result<(), CallerMmsModelError> {
        self.validate_members_with_limit(variables, self.limits.max_write_items, false)?;
        if variables.len() != values.len() {
            return Err(CallerMmsModelError::ValueCount {
                expected: variables.len(),
                actual: values.len(),
            });
        }
        for (index, (variable, value)) in variables.iter().zip(values.iter()).enumerate() {
            if let Some(first) = variables
                .iter()
                .take(index)
                .position(|other| other.name == variable.name)
            {
                return Err(CallerMmsModelError::Duplicate {
                    first,
                    second: index,
                });
            }
            let row = self
                .rows
                .iter()
                .find(|row| row.name == variable.name)
                .expect("validated model member");
            if !row.writable {
                return Err(CallerMmsModelError::ReadOnly(index));
            }
            row.value
                .validate(value)
                .map_err(|error| CallerMmsModelError::Value { index, error })?;
        }
        for (variable, value) in variables.iter().zip(values.iter()) {
            self.rows
                .iter_mut()
                .find(|row| row.name == variable.name)
                .expect("validated model member")
                .value
                .set(value)
                .expect("preflighted deterministic model encoding");
        }
        Ok(())
    }
    /// Preflight the complete application batch without touching model memory.
    /// Duplicate whole-value targets are rejected; unknown/read-only/type/storage failures are indexed.
    /// # Errors
    /// Batch quota, duplicate/unknown/read-only targets or value preflight failure.
    pub fn validate_writes(
        &self,
        writes: &[CallerMmsWrite<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.validate_assignments(writes, false)
    }
    /// Preflight trusted process updates, including peer-read-only input attributes.
    /// Schema, capacity, duplicate-target and batch limits remain enforced.
    /// This is an application-only operation, never MMS Write authorization.
    /// # Errors
    /// Any assignment fails validation; no model storage is changed.
    pub fn validate_process_updates(
        &self,
        updates: &[CallerMmsWrite<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.validate_assignments(updates, true)
    }
    fn validate_assignments(
        &self,
        writes: &[CallerMmsWrite<'_>],
        process: bool,
    ) -> Result<(), CallerMmsModelError> {
        self.validate_assignment_source(
            writes.len(),
            |index| writes[index].name,
            |index| writes[index].value,
            process,
        )
    }
    // Immutable original projections only; this performs validation, never callback/commit.
    pub(in crate::server) fn validate_process_assignment_source<'a>(
        &self,
        count: usize,
        names: impl Fn(usize) -> ObjectName<'a>,
        values: impl Fn(usize) -> BorrowedData<'a>,
    ) -> Result<(), CallerMmsModelError> {
        self.validate_assignment_source(count, names, values, true)
    }
    fn validate_assignment_source<'a>(
        &self,
        count: usize,
        names: impl Fn(usize) -> ObjectName<'a>,
        values: impl Fn(usize) -> BorrowedData<'a>,
        process: bool,
    ) -> Result<(), CallerMmsModelError> {
        if count > self.limits.max_write_items {
            return Err(CallerMmsModelError::Limit {
                resource: "write items",
                maximum: self.limits.max_write_items,
            });
        }
        for index in 0..count {
            let name = names(index);
            if let Some(first) = (0..index).find(|&other| names(other) == name) {
                return Err(CallerMmsModelError::Duplicate {
                    first,
                    second: index,
                });
            }
            let row = self
                .rows
                .iter()
                .find(|row| row.name == name)
                .ok_or(CallerMmsModelError::UnknownObject(index))?;
            if !process && !row.writable {
                return Err(CallerMmsModelError::ReadOnly(index));
            }
            row.value
                .validate(values(index))
                .map_err(|error| CallerMmsModelError::Value { index, error })?;
        }
        Ok(())
    }
    /// Commit all whole-value assignments after complete preflight; every Result failure is atomic.
    /// This is an explicit local application policy, not a claim that MMS Write is transactional.
    /// No application callback/event/authorization hook runs between preflight and commit.
    /// # Errors
    /// Complete batch preflight failures, preserving all bytes, lengths and registration metadata.
    /// # Panics
    /// Only if an internal invariant makes deterministic commit differ from successful preflight.
    /// Safe Rust cannot mutate retained names/schema or immutable input between these stages.
    pub fn write_atomic(
        &mut self,
        writes: &[CallerMmsWrite<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.validate_writes(writes)?;
        self.commit_assignments(writes);
        Ok(())
    }
    /// Atomically publish trusted physical/process attributes in the original model.
    /// Use one batch for related values such as stVal/q/t. Read-only flags remain unchanged;
    /// protected peer Write still follows its existing permission and policy checks.
    /// No allocation, callback, clock inference, reporting or history publication is performed.
    /// Polling applications must serialize this call with service/report processing.
    /// # Errors
    /// Complete preflight failure preserves all bytes, lengths, names, schemas and flags.
    /// # Panics
    /// Only if deterministic commit differs from the immutable successful preflight.
    pub fn update_process_atomic(
        &mut self,
        updates: &[CallerMmsWrite<'_>],
    ) -> Result<(), CallerMmsModelError> {
        self.validate_process_updates(updates)?;
        self.commit_assignments(updates);
        Ok(())
    }
    fn commit_assignments(&mut self, writes: &[CallerMmsWrite<'_>]) {
        for write in writes {
            let row = self
                .rows
                .iter_mut()
                .find(|row| row.name == write.name)
                .expect("preflighted model target");
            row.value
                .set(write.value)
                .expect("preflighted deterministic model encoding");
        }
    }
    /// Reclaim original application rows; no bytes are cleared and no wire cleanup occurs.
    pub fn into_rows(self) -> &'rows mut [CallerMmsVariable<'name, 'schema, 'memory>] {
        self.rows
    }
}
fn validate_rows(
    rows: &[CallerMmsVariable<'_, '_, '_>],
    limits: CallerMmsModelLimits,
) -> Result<(), CallerMmsModelError> {
    if rows.len() > limits.max_variables {
        return Err(CallerMmsModelError::Limit {
            resource: "variables",
            maximum: limits.max_variables,
        });
    }
    let names = VariableAccessLimits {
        max_identifier_length: limits.max_identifier_length,
        ..VariableAccessLimits::default()
    };
    for (index, row) in rows.iter().enumerate() {
        crate::writer::measured(|writer| {
            crate::variable_access::borrowed::encode_object_name(row.name, names, writer)
        })
        .map_err(CallerMmsModelError::Name)?;
        if let Some(first) = rows[..index]
            .iter()
            .position(|other| other.name == row.name)
        {
            return Err(CallerMmsModelError::Duplicate {
                first,
                second: index,
            });
        }
    }
    Ok(())
}
/// Failed attachment returning the untouched application row array without allocation.
#[derive(Debug)]
pub struct CallerMmsModelAttachError<'rows, 'name, 'schema, 'memory> {
    rows: &'rows mut [CallerMmsVariable<'name, 'schema, 'memory>],
    error: CallerMmsModelError,
}
impl<'rows, 'name, 'schema, 'memory> CallerMmsModelAttachError<'rows, 'name, 'schema, 'memory> {
    /// Original validation error.
    pub const fn error(&self) -> &CallerMmsModelError {
        &self.error
    }
    /// Recover original row array and detailed error without changing row state.
    pub fn into_parts(
        self,
    ) -> (
        &'rows mut [CallerMmsVariable<'name, 'schema, 'memory>],
        CallerMmsModelError,
    ) {
        (self.rows, self.error)
    }
}
impl core::fmt::Display for CallerMmsModelAttachError<'_, '_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.error.fmt(f)
    }
}
impl core::error::Error for CallerMmsModelAttachError<'_, '_, '_, '_> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}
