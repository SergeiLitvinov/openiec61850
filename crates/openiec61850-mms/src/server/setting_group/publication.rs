//! Physical SG activation participates in the original exclusive event/history transaction.
use super::{
    CallerMmsSettingGroup, CallerSettingActivationError, CallerSettingGroupError,
    CallerSettingGroupHandler,
};
use crate::{
    data::BorrowedDataValues,
    journal::CallerJournalStore,
    server::{
        CallerMmsJournalRecord, CallerMmsModel, CallerMmsPreparedWrite, CallerMmsReportEventTarget,
        CallerMmsReportRuntimeError, CallerMmsRoutedLogGroup, CallerMmsWriteBuffer,
        CallerMmsWriteLimits,
    },
    variable_access::{
        BorrowedVariableSpecification, BorrowedVariables, type_description::TypeLimits,
    },
};
impl<E> From<CallerMmsReportRuntimeError> for CallerSettingActivationError<E> {
    fn from(error: CallerMmsReportRuntimeError) -> Self {
        Self::Publication(error)
    }
}
impl CallerMmsSettingGroup<'_, '_, '_, '_> {
    /// Activate through installed original RCB services and actual version-checked DataSets.
    /// Sources cover every target in installed order. Copied service metadata supplies DatSet
    /// and ConfRev; actual prepared SG assignments and complete original membership/projections
    /// are validated before routed history and physical admission. No source proof is supplied
    /// by callers. Failure preserves model, groups, windows and journals; temporary proof stamps
    /// are cleared. Uses caller candidates/encoded scratch, with no allocation or transport.
    /// # Errors
    /// Missing service binding/model version, stale/foreign/mismatched source, original admission
    /// or physical refusal. Requires targets lent by CallerMmsRcbGroupService::event_targets.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original explicit model/source/report/log/physical owners"
    )]
    pub fn activate_named_routed_logs_with_candidates<'dataset, H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                crate::server::CallerMmsBoundDataSet<'dataset>,
                crate::server::CallerNamedListBindingError,
            >,
        >,
        group_logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_named_routed_logs_with_sources(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            encoded_values,
            handler,
            targets,
            sources,
            group_logs,
            None,
        )
    }

    /// Activate with qualified report sources and optionally require a named source for every
    /// routed log. Supplied log sources must match the original journal, member count and exact
    /// activation mapping before the actuator or any publication reservation runs.
    /// Supplying log sources requires complete activation mappings for both reports and logs.
    /// Passing None retains the explicit caller-managed log routing profile.
    /// # Errors
    /// Original model, source, mapping, publication or physical admission refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Original model, report and log sources, transaction workspace and owners"
    )]
    pub fn activate_named_routed_logs_with_sources<'dataset, H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                crate::server::CallerMmsBoundDataSet<'dataset>,
                crate::server::CallerNamedListBindingError,
            >,
        >,
        group_logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
        log_sources: Option<&[crate::server::CallerMmsRoutedLogSource<'_, '_>]>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_named_routed_logs_with_source_iter(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            encoded_values,
            handler,
            targets,
            sources,
            group_logs,
            log_sources.map(|sources| sources.iter().copied().map(Ok)),
        )
    }

    /// Iterator form of named routed activation for callers resolving sources from a scoped
    /// registry without an intermediate array. An iterator error refuses the whole activation.
    /// # Errors
    /// Original model, source, mapping, publication or physical admission refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Caller supplies the model, work buffers and publication targets for atomic activation"
    )]
    pub fn activate_named_routed_logs_with_source_iter<
        'dataset,
        'log_data,
        'log_binding,
        H: CallerSettingGroupHandler,
    >(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        sources: impl ExactSizeIterator<
            Item = Result<
                crate::server::CallerMmsBoundDataSet<'dataset>,
                crate::server::CallerNamedListBindingError,
            >,
        >,
        group_logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
        log_sources: Option<
            impl ExactSizeIterator<
                Item = Result<
                    crate::server::CallerMmsRoutedLogSource<'log_data, 'log_binding>,
                    crate::server::CallerNamedListBindingError,
                >,
            >,
        >,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_projected(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            encoded_values,
            handler,
            |prepared, admit| {
                prepared.stage_installed_named_routed_logs_admitted(
                    now,
                    targets,
                    sources,
                    log_sources,
                    group_logs.destinations,
                    group_logs.logs,
                    group_logs.pending,
                    admit,
                )
            },
        )
    }
    /// Runtime-cardinality activation through the same original report/history admission.
    /// Caller candidates cover every SG assignment followed by ActSG/LActTm. All publication
    /// reservations precede the actuator; refusal preserves retained participants. encoded_values
    /// fits the complete committed group BER plus up to 15 bytes for ActSG/LActTm. No arrays,
    /// allocation or transport are introduced. Callback failure must preserve physical state.
    /// # Errors
    /// Original binding/model/candidate/publication or application refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit original model, actuation and publication owners"
    )]
    pub fn activate_events_with_candidates<H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_projected(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            encoded_values,
            handler,
            |prepared, admit| prepared.stage_report_events_admitted(now, targets, journal, admit),
        )
    }
    /// Runtime-cardinality activation with original routed LCB/journal and RCB owners.
    /// Admission, rollback and source order match activate_routed_logs; complete caller
    /// candidates and encoded_values scratch replace const-N metadata while preserving the
    /// original transaction. Scratch fits the complete group BER plus at most 15 metadata bytes.
    /// # Errors
    /// Original binding/model/publication capacity, clock, identity or actuator refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit original model, actuation and routed publication owners"
    )]
    pub fn activate_routed_logs_with_candidates<H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        encoded_values: &mut [u8],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        group_logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_projected(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            encoded_values,
            handler,
            |prepared, admit| {
                prepared.stage_routed_logs_admitted(
                    now,
                    targets,
                    group_logs.destinations,
                    group_logs.logs,
                    group_logs.pending,
                    admit,
                )
            },
        )
    }
    /// Activate the original committed group together with all RCB change windows and optional
    /// history. All model/window/history admission precedes the physical application callback.
    /// Callback refusal drops every reservation; it must preserve the application's physical state.
    /// Success publishes SG/ActSG/LActTm, active state and events together without further fallible
    /// operations. This is local admission; delivery, persistence and physical rollback are external.
    /// N is the binding count plus two. Candidate buffers cover all N original assignments.
    /// Event source positions are committed binding order, then ActSG and LActTm.
    /// # Errors
    /// Original binding/value/candidate/report/history refusal or application activation failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit original model, physical action and independent publication owners"
    )]
    pub fn activate_events<const N: usize, H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_with_publication::<N, H>(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            handler,
            |prepared, admit| prepared.stage_report_events_admitted(now, targets, journal, admit),
        )
    }
    /// Activate with all original RCBs and routed LCB/journal owners. Shared journals reserve all
    /// selected records before actuation. Any late route/capacity/clock/ID/handler refusal preserves
    /// all retained participants and releases every acquired gate. Spare scratch may change.
    /// Source order and callback contract match activate_events; no transport is installed.
    /// # Errors
    /// Same activation contract plus original routed producer/history admission refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Explicit physical action and original routed publication group"
    )]
    pub fn activate_routed_logs<const N: usize, H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        handler: &mut H,
        targets: &mut [CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        group_logs: CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        self.activate_with_publication::<N, H>(
            model,
            group,
            now,
            utc,
            types,
            limits,
            candidates,
            handler,
            |prepared, admit| {
                prepared.stage_routed_logs_admitted(
                    now,
                    targets,
                    group_logs.destinations,
                    group_logs.logs,
                    group_logs.pending,
                    admit,
                )
            },
        )
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Internal common activation path retains all original ownership and limits"
    )]
    fn activate_with_publication<const N: usize, H: CallerSettingGroupHandler>(
        &mut self,
        model: &mut CallerMmsModel<'_, '_, '_, '_>,
        group: u16,
        now: u64,
        utc: [u8; 8],
        types: TypeLimits,
        limits: CallerMmsWriteLimits,
        candidates: &mut [CallerMmsWriteBuffer<'_>],
        handler: &mut H,
        publish: impl FnOnce(
            CallerMmsPreparedWrite<'_, '_, '_, '_, '_, '_, '_, '_>,
            &mut dyn FnMut() -> Result<(), CallerSettingActivationError<H::Error>>,
        ) -> Result<usize, CallerSettingActivationError<H::Error>>,
    ) -> Result<usize, CallerSettingActivationError<H::Error>> {
        use CallerSettingActivationError as E;
        let writes = self.activation_writes::<N, H::Error>(model, group, &utc, types)?;
        let variables = writes.map(|w| BorrowedVariableSpecification {
            name: w.name,
            alternate_access: None,
        });
        let values = writes.map(|w| w.value);
        let prepared = model
            .prepare_process_update(
                BorrowedVariables::from_slice(&variables),
                BorrowedDataValues::from_slice(&values),
                limits,
                candidates,
            )
            .map_err(E::Model)?;
        let selected = publish(prepared, &mut || {
            let values = self
                .core
                .committed(group)
                .expect("original group preflighted");
            handler
                .activate(group, values)
                .map_err(|error| E::Core(CallerSettingGroupError::Application(error)))
        })?;
        self.core.publish_activation(group, now);
        self.activation = utc;
        Ok(selected)
    }
}
