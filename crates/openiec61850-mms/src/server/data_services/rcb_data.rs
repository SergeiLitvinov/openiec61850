//! Ready scoped composition of original RCB and protected ordinary model services.
use super::CallerMmsLocalDataServices;
use crate::server::{
    BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsRcbAccessPolicy, CallerMmsRcbDataError,
    CallerMmsRcbDataFailure, CallerMmsRcbDataWorkspace, CallerMmsRcbGroupService,
    CallerMmsRcbService,
};
impl<P: CallerMmsAccessPolicy> CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P> {
    /// Compose original CO, heterogeneous SGCB, RCB, LCB and ordinary MMS services without heap.
    /// All configured contexts must share the association, generation and monotonic time;
    /// original model bindings and intersected codec/response quotas are checked first.
    /// Each participating family admits the complete expanded list/count. CO requires explicit
    /// authorize_ied_batch/authorize_ied_named_list opt-in; standalone CO APIs are unchanged.
    /// Read snapshots and complete worst-case result/reply sizes precede all callbacks.
    /// Every non-CO Read member is authorized before the first state-changing Read(SBO).
    /// CO selection refusals become indexed Read negatives, preserving prior selections.
    /// Other Read refusals remain whole-operation failures before any selection/output.
    /// Registered Oper/SBOw/Cancel Read snapshots require authorize_ied_read plus original
    /// ordinary Read batch/member permission. They disclose retained command data, not feedback.
    /// Mixed Write is sequential with original indexed errors and actuator/outcome handling;
    /// pure RCB/LCB retains original atomicity. No joint event/history transaction is inferred.
    /// Producer results need one slot per expanded Read member when any CO Read participates.
    /// reply is independent singleton scratch; CO model candidates use local write_scratch,
    /// not control_dispatch.candidates. SGCB scratch follows handle_setting_producer_data.
    /// Save completed output for transport retry; never rerun selection/actuation for queue retry.
    /// Ordinary-only requests return None for protected fallback. Unsupported or unbound
    /// specialized names are refused even when no supported endpoint owns the request.
    /// # Errors
    /// Original binding/context/profile/storage, scope, Read or aggregate authorization refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original owners and explicit caller scratch"
    )]
    pub fn handle_ied_data<
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: crate::server::CallerMmsLcbAccessPolicy,
        S: crate::server::setting_group::CallerSettingServicePolicy,
        C: crate::server::control_service::ControlServicePolicy,
        H: crate::server::control_service::CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &mut crate::server::CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            crate::server::CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &mut crate::server::setting_group::CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &mut crate::server::setting_group::CallerSettingGroupDispatch<'_, '_, S>,
        controls: &mut crate::server::control_service::CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &mut crate::server::control_service::ControlDispatch<'_, '_, C, H>,
        reply: &mut [u8],
        request: BorrowedServerRequest<'_>,
        workspace: &mut crate::server::CallerMmsProducerDataWorkspace<'_, '_>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        self.handle_ied_data_profile(
            group,
            logs,
            settings,
            setting_dispatch,
            controls,
            control_dispatch,
            reply,
            request,
            workspace,
            None,
            errors,
            output,
        )
    }
    /// Compose the same common IED Write with explicit per-member publication coordination.
    /// Complete response/aggregate admission precedes coordination; original member policy
    /// and command preflight remain mandatory. The coordinator borrows actual service owners
    /// only for the current setting-family member and must release them before returning.
    /// Earlier commits and original indexed outcomes retain their sequential semantics.
    /// # Errors
    /// Original family/member refusal or publication-owner setup failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original owners and explicit caller scratch"
    )]
    pub fn handle_ied_data_coordinated<
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: crate::server::CallerMmsLcbAccessPolicy,
        S: crate::server::setting_group::CallerSettingServicePolicy,
        C: crate::server::control_service::ControlServicePolicy,
        H: crate::server::control_service::CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &mut crate::server::CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            crate::server::CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &mut crate::server::setting_group::CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &mut crate::server::setting_group::CallerSettingGroupDispatch<'_, '_, S>,
        controls: &mut crate::server::control_service::CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &mut crate::server::control_service::ControlDispatch<'_, '_, C, H>,
        reply: &mut [u8],
        request: BorrowedServerRequest<'_>,
        workspace: &mut crate::server::CallerMmsProducerDataWorkspace<'_, '_>,
        coordinator: &mut dyn crate::server::CallerMmsIedSettingCoordinator<R, L>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        self.handle_ied_data_profile(
            group,
            logs,
            settings,
            setting_dispatch,
            controls,
            control_dispatch,
            reply,
            request,
            workspace,
            Some(coordinator),
            errors,
            output,
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "One shared common IED engine with optional publication"
    )]
    pub(in crate::server) fn handle_ied_data_profile<
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: crate::server::CallerMmsLcbAccessPolicy,
        S: crate::server::setting_group::CallerSettingServicePolicy,
        C: crate::server::control_service::ControlServicePolicy,
        H: crate::server::control_service::CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &mut crate::server::CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            crate::server::CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &mut crate::server::setting_group::CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &mut crate::server::setting_group::CallerSettingGroupDispatch<'_, '_, S>,
        controls: &mut crate::server::control_service::CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &mut crate::server::control_service::ControlDispatch<'_, '_, C, H>,
        reply: &mut [u8],
        request: BorrowedServerRequest<'_>,
        workspace: &mut crate::server::CallerMmsProducerDataWorkspace<'_, '_>,
        coordinator: Option<&mut dyn crate::server::CallerMmsIedSettingCoordinator<R, L>>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        let mut source = crate::server::rcb_service::LegacyLogs {
            group: Some(logs),
            coordinator,
        };
        self.handle_ied_data_source(
            group,
            &mut source,
            settings,
            setting_dispatch,
            controls,
            control_dispatch,
            reply,
            request,
            workspace,
            errors,
            output,
        )
    }
    /// Common IED composition over scoped views of original LCB/catalog/journal owners.
    /// Uses the same full reply/context/list/policy/member pipeline as handle_ied_data.
    /// Each source view ends before the next operation. An opted-in source can publish an
    /// admitted original SGCB member using shared journals after all inspection loans end.
    /// Pure-family atomicity and actual indexed outcomes are unchanged. Save completed replies.
    /// # Errors
    /// Original source/profile/context/binding, aggregate admission or scoped operation refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Independent original services and caller workspaces"
    )]
    pub fn handle_ied_data_source<
        R: CallerMmsRcbAccessPolicy + ?Sized,
        A: crate::server::CallerMmsIedLogSource<R> + ?Sized,
        S: crate::server::setting_group::CallerSettingServicePolicy,
        C: crate::server::control_service::ControlServicePolicy,
        H: crate::server::control_service::CallerControlGroupHandler<Error = u16>,
    >(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &mut A,
        settings: &mut crate::server::setting_group::CallerMmsSettingServiceGroup<'_, '_>,
        setting_dispatch: &mut crate::server::setting_group::CallerSettingGroupDispatch<'_, '_, S>,
        controls: &mut crate::server::control_service::CallerMmsControlGroup<'_, '_, '_>,
        control_dispatch: &mut crate::server::control_service::ControlDispatch<'_, '_, C, H>,
        reply: &mut [u8],
        request: BorrowedServerRequest<'_>,
        workspace: &mut crate::server::CallerMmsProducerDataWorkspace<'_, '_>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        let mut settings = crate::server::setting_group::SettingDataBridge {
            group: settings,
            dispatch: setting_dispatch,
        };
        let mut controls = crate::server::control_service::ControlDataBridge {
            group: controls,
            dispatch: control_dispatch,
            reply,
        };
        group.handle_data_source(
            self.model,
            self.lists,
            self.association,
            self.policy,
            self.limits,
            self.buffers.write_scratch,
            request,
            &mut workspace.data,
            Some(logs),
            workspace.logs,
            Some(&mut settings),
            Some(&mut controls),
            errors,
            output,
        )
    }
    /// Compose configured live RCBs with ordinary data through the original model and policies.
    /// Named lists resolve in this original association. Participating policies admit the complete
    /// expanded batch/list before any mutation; member policies retain original expanded indices.
    /// Mixed Read is all-or-error and stages every value before policy/output. Mixed Write is
    /// sequential per member with explicit failure mapping; earlier successes are not rolled back.
    /// Pure RCB requests keep the original all-endpoint atomic profile. Requests with no configured
    /// RCB return None for further explicit dispatch. Foreign CO/LG/SG/SE or unbound RP/BR members
    /// of a mixed request never use raw cached values. All scratch may change on refusal.
    /// Save completed replies before transport retries rather than repeating service dispatch.
    /// # Errors
    /// Original context/table, scope, request/reply/storage/Read or aggregate-policy refusal.
    pub fn handle_rcb_data<R: CallerMmsRcbAccessPolicy + ?Sized>(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        request: BorrowedServerRequest<'_>,
        workspace: &mut CallerMmsRcbDataWorkspace<'_, '_>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        group.handle_data::<_, NoLogPolicy>(
            self.model,
            self.lists,
            self.association,
            self.policy,
            self.limits,
            self.buffers.write_scratch,
            request,
            workspace,
            None,
            &mut [],
            None,
            None,
            None,
            errors,
            output,
        )
    }
    /// Compose original RCBs, LCBs/journals and ordinary values without allocation.
    /// Every original association/generation/time must agree. Service quotas are intersected.
    /// Each participating family admits the full scoped list/batch before member callbacks;
    /// the ordinary policy participates only when an ordinary member exists. Read stages all
    /// values before policy/output, preserving LCB structures/component permissions. Mixed
    /// Write is sequential with indexed outcomes; pure RCB or pure LCB Write retains its original
    /// group-atomic profile. Original quiescence/catalog/journal gates remain mandatory. No
    /// report delivery, log entry, control execution or raw specialized cache access is inferred.
    /// # Errors
    /// Original identity/profile/workspace/Read, scope or aggregate authorization refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Disjoint original service owners and independent caller scratch"
    )]
    pub fn handle_producer_data<
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: crate::server::CallerMmsLcbAccessPolicy,
    >(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &mut crate::server::CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            crate::server::CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        request: BorrowedServerRequest<'_>,
        workspace: &mut crate::server::CallerMmsProducerDataWorkspace<'_, '_>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        group.handle_data(
            self.model,
            self.lists,
            self.association,
            self.policy,
            self.limits,
            self.buffers.write_scratch,
            request,
            &mut workspace.data,
            Some(logs),
            workspace.logs,
            None,
            None,
            None,
            errors,
            output,
        )
    }
    /// Compose original heterogeneous SGCBs, RCBs, LCBs/journals and ordinary MMS values.
    /// All contexts must agree on association, generation and monotonic time. Activation UTC,
    /// per-controller actuators and publication strategies remain with the original SGCB group.
    /// Full profiles and original model bindings are admitted before callbacks. Each participating
    /// family sees the full original list/count; member callbacks retain expanded indices.
    /// Read stages all values before policy/output. Mixed and SGCB Write use original sequential
    /// per-member admission; pure RCB/LCB retain original atomicity. Map all Write failures through
    /// errors; dispatch.failures is used only by standalone setting dispatch. SGCB scratch needs
    /// owners for every expanded member and candidates for every Write member; its separate
    /// targets/read/result arrays are unused here. Producer scratch follows handle_producer_data.
    /// No implicit events, history, physical actuation policy or cross-family transaction is added.
    /// Non-Read/Write requests return None for explicit discovery/metadata composition.
    /// # Errors
    /// Original binding/context/profile/workspace, list, Read or aggregate-policy refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Disjoint original controllers and independent caller dispatch resources"
    )]
    pub fn handle_setting_producer_data<
        R: CallerMmsRcbAccessPolicy + ?Sized,
        L: crate::server::CallerMmsLcbAccessPolicy,
        S: crate::server::setting_group::CallerSettingServicePolicy,
    >(
        &mut self,
        group: &mut CallerMmsRcbGroupService<
            '_,
            '_,
            CallerMmsRcbService<'_, '_, '_, '_, '_, '_, R>,
        >,
        logs: &mut crate::server::CallerMmsLcbGroupService<
            '_,
            '_,
            '_,
            crate::server::CallerMmsLcbService<'_, '_, '_, '_, '_, '_, L>,
        >,
        settings: &mut crate::server::setting_group::CallerMmsSettingServiceGroup<'_, '_>,
        dispatch: &mut crate::server::setting_group::CallerSettingGroupDispatch<'_, '_, S>,
        request: BorrowedServerRequest<'_>,
        workspace: &mut crate::server::CallerMmsProducerDataWorkspace<'_, '_>,
        errors: &mut impl FnMut(CallerMmsRcbDataFailure<'_>) -> i64,
        output: &mut [u8],
    ) -> Result<Option<usize>, CallerMmsRcbDataError> {
        let mut bridge = crate::server::setting_group::SettingDataBridge {
            group: settings,
            dispatch,
        };
        group.handle_data(
            self.model,
            self.lists,
            self.association,
            self.policy,
            self.limits,
            self.buffers.write_scratch,
            request,
            &mut workspace.data,
            Some(logs),
            workspace.logs,
            Some(&mut bridge),
            None,
            None,
            errors,
            output,
        )
    }
}

struct NoLogPolicy;
impl crate::server::CallerMmsLcbAccessPolicy for NoLogPolicy {}
