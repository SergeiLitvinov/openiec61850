//! One original member lends service owners only inside the existing sequential Write pipeline.
use super::{BorrowedData, BorrowedVariableSpecification, CallerMmsModel, SettingDataComposition};
use crate::server::{
    CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService, CallerMmsLcbService,
    CallerMmsRcbAccessPolicy, CallerMmsRcbGroupService, CallerMmsRcbService,
    setting_group::{CallerSettingPublication, CallerSettingServiceError},
};
trait DataSetView {
    fn bind(
        &self,
        identity: crate::server::CallerNamedListIdentity,
        association: u64,
    ) -> Result<crate::server::CallerMmsBoundDataSet<'_>, crate::server::CallerNamedListBindingError>;
    fn bind_mapped_reference(
        &self,
        reference: &str,
        association: u64,
    ) -> Result<crate::server::CallerMmsBoundDataSet<'_>, crate::server::CallerNamedListBindingError>;
}
impl DataSetView for crate::server::CallerNamedListRegistry<'_, '_> {
    fn bind(
        &self,
        identity: crate::server::CallerNamedListIdentity,
        association: u64,
    ) -> Result<crate::server::CallerMmsBoundDataSet<'_>, crate::server::CallerNamedListBindingError>
    {
        self.bind(identity, association)
    }
    fn bind_mapped_reference(
        &self,
        reference: &str,
        association: u64,
    ) -> Result<crate::server::CallerMmsBoundDataSet<'_>, crate::server::CallerNamedListBindingError>
    {
        self.bind_mapped_reference(reference, association)
    }
}
/// Read-only original registry loan for one admitted SGCB member. Cannot be constructed by callers.
/// Original identity/visibility checks remain authoritative; this is not peer permission.
/// ```compile_fail
/// use openiec61850_mms::server::*;
/// fn escape(member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>, id: CallerNamedListIdentity)
///     -> CallerMmsBoundDataSet<'static> {
///     member.data_sets().bind(id).unwrap()
/// }
/// ```
#[derive(Clone, Copy)]
pub struct CallerMmsSettingDataSets<'registry> {
    registry: &'registry dyn DataSetView,
    association: u64,
}
impl<'registry> CallerMmsSettingDataSets<'registry> {
    pub(super) fn new(
        registry: &'registry crate::server::CallerNamedListRegistry<'_, '_>,
        association: u64,
    ) -> Self {
        Self {
            registry,
            association,
        }
    }
    /// Bind an expected original definition under this member's actual association visibility.
    /// # Errors
    /// Missing/foreign/stale identity or inaccessible association-owned definition.
    pub fn bind(
        self,
        identity: crate::server::CallerNamedListIdentity,
    ) -> Result<
        crate::server::CallerMmsBoundDataSet<'registry>,
        crate::server::CallerNamedListBindingError,
    > {
        self.registry.bind(identity, self.association)
    }
    /// Resolve the currently visible generation of an installed MMS DatSet reference.
    /// Use `bind` when a previously admitted generation must still be current.
    /// # Errors
    /// Invalid reference, missing namespace or inaccessible definition.
    pub fn bind_mapped_reference(
        self,
        reference: &str,
    ) -> Result<
        crate::server::CallerMmsBoundDataSet<'registry>,
        crate::server::CallerNamedListBindingError,
    > {
        self.registry
            .bind_mapped_reference(reference, self.association)
    }
}

/// One original SGCB-family Write, after complete response and aggregate admission.
/// Only the original router constructs this value. Dispatch consumes it once and still
/// performs original command/schema preflight and member authorization. No owner or request
/// reference may be retained. The router keeps the actual dispatch outcome authoritative.
/// ```compile_fail
/// use openiec61850_mms::server::{CallerMmsSettingWrite, setting_group::CallerSettingPublication};
/// fn replay(member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>, publication: &mut dyn CallerSettingPublication) {
///     let _ = member.dispatch(publication);
///     let _ = member.dispatch(publication); // The original member has already been consumed.
/// }
/// ```
pub struct CallerMmsSettingWrite<'call, 'slots, 'schema, 'names, 'memory, 'value> {
    pub(super) data_sets: CallerMmsSettingDataSets<'call>,
    pub(super) model: &'call mut CallerMmsModel<'slots, 'schema, 'names, 'memory>,
    pub(super) settings: &'call mut dyn SettingDataComposition,
    pub(super) index: usize,
    pub(super) variable: BorrowedVariableSpecification<'value>,
    pub(super) value: BorrowedData<'value>,
    pub(super) outcome: &'call mut Option<Result<(), CallerSettingServiceError>>,
}
impl<'value> CallerMmsSettingWrite<'_, '_, '_, '_, '_, 'value> {
    /// Original expanded request position, including named-list members.
    pub const fn index(&self) -> usize {
        self.index
    }
    /// Original scoped engineering target/selection; inspection grants no permission.
    pub const fn variable(&self) -> BorrowedVariableSpecification<'value> {
        self.variable
    }
    /// Original proposed selected value; inspection does not execute a command.
    pub const fn proposed(&self) -> BorrowedData<'value> {
        self.value
    }
    /// Run the original member once with an explicit current-owner publication profile.
    /// Non-ActSG commands keep their existing editing/lifecycle behavior. ActSG requires
    /// an opted-in strategy; model-only/custom legacy strategies refuse by default.
    /// Refusal affects this member only; earlier successful Write members remain committed.
    /// # Errors
    /// Original schema/binding/permission/edit/activation/publication refusal.
    pub fn dispatch(
        self,
        publication: &mut dyn CallerSettingPublication,
    ) -> Result<(), CallerSettingServiceError> {
        let result = self.settings.write(
            self.model,
            self.index,
            self.variable,
            self.value,
            Some(publication),
        );
        *self.outcome = Some(result.clone());
        result
    }
}
impl<'call> CallerMmsSettingWrite<'call, '_, '_, '_, '_, '_> {
    /// Borrow the actual original registry independently of consuming this member with dispatch.
    /// No registry/model mutation or reference escape beyond the original call is permitted.
    pub const fn data_sets(&self) -> CallerMmsSettingDataSets<'call> {
        self.data_sets
    }
}
/// Scoped owner coordinator for one original SGCB-family member in a common IED Write.
/// Borrow actual report/log targets and independent caller workspace, then consume `member`
/// through `dispatch`. Loan setup must not change retained state or invoke an actuator.
/// The publication strategy runs only after the original member's authorization and preflight.
/// Dropping all loans before returning permits the next RCB/LCB/CO/ordinary member to use
/// the same original services. No allocation, transport or replay is introduced.
/// Returning success without dispatch becomes Profile refusal; an actual dispatch outcome
/// cannot be changed afterward by swallowing its error or returning another error.
pub trait CallerMmsIedSettingCoordinator<
    R: CallerMmsRcbAccessPolicy + ?Sized,
    L: CallerMmsLcbAccessPolicy,
>
{
    /// Coordinate one admitted member; None logs means the caller installed no log family.
    /// # Errors
    /// Owner/context/staging setup or original member/publication refusal.
    fn write(
        &mut self,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: Option<
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
            >,
        >,
        member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError>;
}
