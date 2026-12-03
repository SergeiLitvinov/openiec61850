//! Scoped service views over original log/catalog/journal owners; no second protocol engine.
use super::{
    BorrowedData, BorrowedServerRequest, BorrowedVariableSpecification, CallerMmsLcbGroupTarget,
    CallerMmsLcbServiceError as Error, CallerMmsRcbServiceContext, CallerMmsWriteBuffer,
    CallerNamedList, LogDataAccess, ServerServiceLimits, VariableAccessLimits,
};
use crate::server::CallerMmsServiceHandler;
use crate::server::{
    CallerMmsIedSettingCoordinator, CallerMmsLcbAccessPolicy, CallerMmsLcbGroupService,
    CallerMmsLcbGroupWorkspace, CallerMmsLcbService, CallerMmsRcbAccessPolicy,
    CallerMmsRcbGroupService, CallerMmsRcbService, CallerMmsSettingWrite,
    setting_group::CallerSettingServiceError,
};
use core::marker::PhantomData;
/// A short-lived view of the original log services, with no view retained between operations.
/// Implementations keep original control, catalog, journal, policies and workspace owners alive
/// and stable. Construct service views for `call` only, then retire all journal/catalog loans
/// before returning. Recreating a view must never reset original state, clocks or policy state.
/// Names, endpoint order, context and quotas remain consistent throughout a request; actual
/// selected destinations and history must be current at each operation. No authority is inferred.
///
/// This allows a shared journal to alternate MMS inspection and exclusive routed publication.
/// The existing engine still owns complete reply/aggregate/member admission, pure-family
/// atomic batches and authoritative indexed outcomes. Each closure can be consumed only once;
/// skipping it refuses the operation, and a later factory error cannot relabel its actual result.
/// Use explicit caller storage; no allocation, transport, sampling or physical action is implied.
pub trait CallerMmsIedLogSource<R: CallerMmsRcbAccessPolicy + ?Sized> {
    /// Original policy type retained independently of short-lived service views.
    type Policy: CallerMmsLcbAccessPolicy;
    /// Lend original services for exactly one scoped operation. Setup/teardown must not invoke
    /// an actuator or alter retained state. The closure must not retain any view reference.
    /// # Errors
    /// Original owner/context/profile/workspace refusal before invoking the operation.
    /// ```compile_fail
    /// use openiec61850_mms::server::{CallerMmsIedLogSource, CallerMmsRcbAccessPolicy};
    /// fn escape<R: CallerMmsRcbAccessPolicy, S: CallerMmsIedLogSource<R>>(source: &mut S) {
    ///     let _view = source.with_logs(|group| Ok(group));
    /// }
    /// ```
    fn with_logs<T>(
        &mut self,
        call: impl FnOnce(
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Self::Policy>,
            >,
        ) -> Result<T, Error>,
    ) -> Result<T, Error>;
    /// Opt in to ordinary peer Write publication through the original log owners.
    /// The common engine performs reply, batch and member authorization before preparing values.
    fn coordinates_process(&self) -> bool {
        false
    }
    /// Consume an authorized original model transaction, atomically admitting selected histories.
    /// Failure must preserve the model and all retained log owners. No report mapping is inferred.
    /// # Errors
    /// Unsupported profile, projection, clock, capacity or history admission refusal.
    fn write_process(
        &mut self,
        _prepared: crate::server::CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), Error> {
        Err(Error::Binding)
    }
    /// Explicit per-member SGCB publication opt-in. Default retains model-only behavior.
    fn coordinates_settings(&self) -> bool {
        false
    }
    /// Coordinate one original SGCB-family member after earlier scoped views have ended.
    /// Use the original transaction with current owners and consume the original member once.
    /// Original authorization still precedes publication/physical admission. Retained participants
    /// must survive refusal; actual dispatch outcomes cannot be overridden after dispatch.
    /// # Errors
    /// Unsupported profile or original setting/publication/physical admission refusal.
    fn write_setting(
        &mut self,
        _reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        _member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        Err(CallerSettingServiceError::Profile)
    }
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, S: CallerMmsIedLogSource<R> + ?Sized>
    CallerMmsIedLogSource<R> for &mut S
{
    type Policy = S::Policy;
    fn coordinates_process(&self) -> bool {
        (**self).coordinates_process()
    }
    fn write_process(
        &mut self,
        prepared: crate::server::CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(), Error> {
        (**self).write_process(prepared)
    }
    fn with_logs<T>(
        &mut self,
        call: impl FnOnce(
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, Self::Policy>,
            >,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        (**self).with_logs(call)
    }
    fn coordinates_settings(&self) -> bool {
        (**self).coordinates_settings()
    }
    fn write_setting(
        &mut self,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        (**self).write_setting(reports, member)
    }
}
pub(in crate::server) struct ScopedLogs<R: ?Sized, S> {
    pub(in crate::server) source: S,
    marker: PhantomData<fn(&R)>,
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, S: CallerMmsIedLogSource<R>> ScopedLogs<R, S> {
    pub(in crate::server) fn new(source: S) -> Self {
        Self {
            source,
            marker: PhantomData,
        }
    }
    fn invoke<T>(
        &mut self,
        call: impl FnOnce(
            &mut CallerMmsLcbGroupService<
                '_,
                '_,
                '_,
                CallerMmsLcbService<'_, '_, '_, '_, '_, '_, S::Policy>,
            >,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let mut actual = None;
        let setup = self.source.with_logs(|group| {
            actual = Some(call(group));
            Ok(())
        });
        actual.unwrap_or_else(|| setup.and(Err(Error::Workspace)))
    }
    pub(in crate::server) fn handle_service(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.invoke(|group| group.handle_service(request, output))
    }
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, S: CallerMmsIedLogSource<R>> LogDataAccess
    for ScopedLogs<R, S>
{
    fn info(&mut self) -> Result<Option<(ServerServiceLimits, CallerMmsRcbServiceContext)>, Error> {
        self.invoke(|group| group.info())
    }
    fn target(
        &mut self,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<Option<CallerMmsLcbGroupTarget>, Error> {
        self.invoke(|group| group.target(variable))
    }
    fn stage(
        &mut self,
        variable: BorrowedVariableSpecification<'_>,
        output: &mut CallerMmsWriteBuffer<'_>,
    ) -> Result<(), Error> {
        self.invoke(|group| group.stage(variable, output))
    }
    fn authorize_batch(
        &mut self,
        targets: &[Option<CallerMmsLcbGroupTarget>],
        write: bool,
        list: Option<CallerNamedList<'_>>,
    ) -> Result<(), Error> {
        self.invoke(|group| group.authorize_batch(targets, write, list))
    }
    fn authorize_read(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
    ) -> Result<(), Error> {
        self.invoke(|group| group.authorize_read(index, variable))
    }
    fn write(
        &mut self,
        index: usize,
        variable: BorrowedVariableSpecification<'_>,
        value: BorrowedData<'_>,
    ) -> Result<(), Error> {
        self.invoke(|group| LogDataAccess::write(group, index, variable, value))
    }
    fn pure(
        &mut self,
        request: BorrowedServerRequest<'_>,
        list: Option<CallerNamedList<'_>>,
        encoding: VariableAccessLimits,
        output: &mut [u8],
    ) -> Result<usize, Error> {
        self.invoke(|group| group.pure(request, list, encoding, output))
    }
}
type Group<'e, 'w, 'v, 'a, 'n, 's, 'm, 'b, 'c, P> =
    CallerMmsLcbGroupService<'e, 'w, 'v, CallerMmsLcbService<'a, 'n, 's, 'm, 'b, 'c, P>>;
pub(in crate::server) struct LegacyLogs<
    'g,
    'co,
    'e,
    'w,
    'v,
    'a,
    'n,
    's,
    'm,
    'b,
    'c,
    R: CallerMmsRcbAccessPolicy + ?Sized,
    P: CallerMmsLcbAccessPolicy,
> {
    pub(in crate::server) group: Option<&'g mut Group<'e, 'w, 'v, 'a, 'n, 's, 'm, 'b, 'c, P>>,
    pub(in crate::server) coordinator: Option<&'co mut dyn CallerMmsIedSettingCoordinator<R, P>>,
}
impl<R: CallerMmsRcbAccessPolicy + ?Sized, P: CallerMmsLcbAccessPolicy> CallerMmsIedLogSource<R>
    for LegacyLogs<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_, '_, R, P>
{
    type Policy = P;
    fn with_logs<T>(
        &mut self,
        call: impl FnOnce(&mut Group<'_, '_, '_, '_, '_, '_, '_, '_, '_, P>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if let Some(group) = self.group.as_deref_mut() {
            return call(group);
        }
        let mut endpoints: [CallerMmsLcbService<'_, '_, '_, '_, '_, '_, P>; 0] = [];
        call(&mut CallerMmsLcbGroupService {
            endpoints: &mut endpoints,
            workspace: CallerMmsLcbGroupWorkspace {
                targets: &mut [],
                values: &mut [],
                candidates: &mut [],
                results: &mut [],
            },
        })
    }
    fn coordinates_settings(&self) -> bool {
        self.coordinator.is_some()
    }
    fn write_setting(
        &mut self,
        reports: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        member: CallerMmsSettingWrite<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(), CallerSettingServiceError> {
        self.coordinator
            .as_deref_mut()
            .ok_or(CallerSettingServiceError::Profile)?
            .write(reports, self.group.as_deref_mut(), member)
    }
}
