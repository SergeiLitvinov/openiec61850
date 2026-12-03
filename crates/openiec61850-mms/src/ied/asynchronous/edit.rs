//! Exclusive owned SG/SE editing over the shared caller-memory lifecycle.
use super::{AsyncIedClient, Expected, IedError, IedWake, MmsClientError, MmsClientEvent};
use crate::{
    caller_ied::settings::{
        CallerSettingEngineeringBinding, CallerSettingGroupLifecycle, CallerSettingGroupPhase,
        CallerSettingGroupRecovery, CallerSettingGroupSessionError, CallerSettingGroupStep,
    },
    client::{MmsClientState, ServiceResult},
    data::{BorrowedData, Data, DataLimits},
    data_reference::DataReference,
    ied::DataSelection,
    ied::settings::{SettingGroupCommand, SettingGroupReference, SettingGroupStatus},
    runner::{OwnedData, ReadResult},
    variable_access::type_description::{BorrowedType, TypeDescription, TypeLimits},
    variable_access::{BorrowedAccessPath, BorrowedAlternateAccess},
};
use openiec61850_platform::{ByteStream, OperationContext};
mod snapshot;
pub use snapshot::{AsyncSettingMetadataSnapshot, SettingMetadataSnapshotLimits};

/// Fixed logical device, edit group, admitted-write budget and schema quotas.
pub struct SettingGroupEditConfig {
    /// Validated SGCB reference.
    pub reference: SettingGroupReference,
    /// Explicit nonzero edit group; activation remains a separate operation.
    pub edit_group: u32,
    /// Maximum number of admitted SE writes, including uncertain writes.
    pub maximum_writes: usize,
    /// Include ResvTms in status reads.
    pub reservation_status: bool,
    /// Metadata validation quotas.
    pub types: TypeLimits,
    /// Value validation quotas.
    pub data: DataLimits,
}
impl SettingGroupEditConfig {
    /// Declare an edit scope with default metadata/value quotas.
    pub fn new(reference: SettingGroupReference, edit_group: u32, maximum_writes: usize) -> Self {
        Self {
            reference,
            edit_group,
            maximum_writes,
            reservation_status: false,
            types: TypeLimits::default(),
            data: DataLimits::default(),
        }
    }
}
/// Retains the original client, engineering lease and deadline throughout an edit.
/// Dropping unfinished work disconnects when peer effects or an invocation are possible.
/// Recovery describes local observations, never remote rollback or atomicity.
pub struct AsyncSettingGroupEdit<'scope, 'client, S: ByteStream, W: IedWake<S>> {
    adapter: &'scope mut AsyncIedClient<'client, S, W>,
    config: SettingGroupEditConfig,
    engineering: CallerSettingEngineeringBinding<'scope>,
    context: OperationContext<'scope>,
    lifecycle: CallerSettingGroupLifecycle,
    receipt: &'scope mut Option<CallerSettingGroupRecovery>,
}
#[allow(
    clippy::needless_pass_by_value,
    reason = "Consumes the common lifecycle error through Result::map_err"
)]
fn state_error<E>(error: CallerSettingGroupSessionError<E>) -> IedError<E> {
    match error {
        CallerSettingGroupSessionError::Denied(code) => IedError::Access(code),
        CallerSettingGroupSessionError::WriteLimit => {
            IedError::Invalid("setting-group write budget")
        }
        _ => IedError::Invalid("setting-group lifecycle or readback"),
    }
}
impl<'client, S: ByteStream, W: IedWake<S>> AsyncIedClient<'client, S, W> {
    /// Check status, select the declared group and verify selection on the original association.
    /// The caller must hold a continuous engineering lease for this exact peer/logical device.
    /// An unpolled future leaves receipt untouched; admitted work updates it before awaiting.
    /// # Errors
    /// Invalid configuration/source, existing selection, range/readback, peer or operation stop.
    pub async fn setting_group_edit<'scope>(
        &'scope mut self,
        config: SettingGroupEditConfig,
        engineering: CallerSettingEngineeringBinding<'scope>,
        receipt: &'scope mut Option<CallerSettingGroupRecovery>,
        context: OperationContext<'scope>,
    ) -> Result<AsyncSettingGroupEdit<'scope, 'client, S, W>, IedError<S::Error>> {
        *receipt = None;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        if !engineering.is_current()
            || self.client.state() != MmsClientState::Ready
            || self.client.has_suspended_control()
        {
            return Err(IedError::Invalid(
                "setting-group original source or engineering lease",
            ));
        }
        let lifecycle = CallerSettingGroupLifecycle::new(config.edit_group, config.maximum_writes)
            .map_err(|_| IedError::Invalid("setting-group configuration"))?;
        BorrowedType::from_owned(&TypeDescription::Boolean)
            .check_value(BorrowedData::Boolean(false), config.types, config.data)
            .map_err(|_| IedError::Invalid("setting-group type/value quotas"))?;
        let group = config.edit_group;
        let mut edit = AsyncSettingGroupEdit {
            adapter: self,
            config,
            engineering,
            context,
            lifecycle,
            receipt,
        };
        edit.record();
        edit.status(context).await?;
        edit.command(
            CallerSettingGroupStep::Select,
            SettingGroupCommand::SelectEdit(group),
            context,
        )
        .await?;
        edit.status(context).await?;
        Ok(edit)
    }
}
impl<S: ByteStream, W: IedWake<S>> AsyncSettingGroupEdit<'_, '_, S, W> {
    fn record(&mut self) {
        *self.receipt = Some(self.lifecycle.recovery());
    }
    fn fail(&mut self) {
        let pending = self.lifecycle.recovery().pending;
        self.lifecycle.fail();
        if let Some(id) = pending {
            self.lifecycle.retired(id);
        }
        self.record();
    }
    fn source(&mut self) -> Result<(), IedError<S::Error>> {
        if self.lifecycle.recovery().phase == CallerSettingGroupPhase::Failed {
            return Err(IedError::Invalid("failed setting-group edit"));
        }
        if !self.engineering.is_current()
            || !matches!(
                self.adapter.client.state(),
                MmsClientState::Ready | MmsClientState::Busy
            )
        {
            self.adapter.client.mms_mut().disconnect();
            self.fail();
            return Err(IedError::Invalid(
                "setting-group engineering lease or original association lost",
            ));
        }
        Ok(())
    }
    /// Copy acknowledged state and conservative possible peer effects.
    pub fn recovery(&mut self) -> CallerSettingGroupRecovery {
        let _ = self.source();
        self.lifecycle.recovery()
    }
    fn scope(&mut self, reference: &DataReference, write: bool) -> Result<(), IedError<S::Error>> {
        self.source()?;
        let fc = reference.item().split('$').nth(1);
        if reference.domain() != self.config.reference.domain()
            || !(fc == Some("SE") || (!write && fc == Some("SG")))
        {
            return Err(IedError::Invalid(
                "setting-group logical device or SG/SE constraint",
            ));
        }
        self.context.checkpoint().map_err(MmsClientError::Stopped)?;
        Ok(())
    }
    fn admitted(
        &mut self,
        step: CallerSettingGroupStep,
        id: u32,
    ) -> Result<(), IedError<S::Error>> {
        self.lifecycle.admitted(step, id).map_err(state_error)?;
        self.record();
        Ok(())
    }
    async fn response(
        &mut self,
        id: u32,
        context: OperationContext<'_>,
    ) -> Result<MmsClientEvent, IedError<S::Error>> {
        let result = self
            .adapter
            .completion(Expected::Response(id), context)
            .await;
        match result {
            Err(error) => {
                self.fail();
                Err(error)
            }
            Ok(event) => {
                self.source()?;
                Ok(event)
            }
        }
    }
    async fn status(&mut self, context: OperationContext<'_>) -> Result<(), IedError<S::Error>> {
        self.source()?;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        self.lifecycle
            .preflight(CallerSettingGroupStep::Status)
            .map_err(state_error)?;
        let id = self.adapter.client.begin_setting_group_read(
            &self.config.reference,
            self.config.reservation_status,
            context.deadline_ms(),
        )?;
        self.admitted(CallerSettingGroupStep::Status, id)?;
        let result = match self.response(id, context).await? {
            MmsClientEvent::Read { results, .. } => {
                SettingGroupStatus::from_results(results, self.config.reservation_status)
            }
            _ => Err(IedError::Invalid("unexpected SGCB status")),
        };
        let status = match result {
            Ok(status) => status,
            Err(error) => {
                self.fail();
                return Err(error);
            }
        };
        let result = self
            .lifecycle
            .accept_status(id, status)
            .map_err(state_error);
        self.record();
        result.map(|_| ())
    }
    async fn command(
        &mut self,
        step: CallerSettingGroupStep,
        command: SettingGroupCommand,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.source()?;
        context.checkpoint().map_err(MmsClientError::Stopped)?;
        self.lifecycle.preflight(step).map_err(state_error)?;
        let id = self.adapter.client.begin_setting_group_command(
            &self.config.reference,
            command,
            context.deadline_ms(),
        )?;
        self.admitted(step, id)?;
        self.write_response(id, context).await
    }
    async fn write_response(
        &mut self,
        id: u32,
        context: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        let result = match self.response(id, context).await? {
            MmsClientEvent::Write { results, .. } if results.len() == 1 => self
                .lifecycle
                .accept_write(id, results[0])
                .map_err(state_error),
            _ => {
                self.fail();
                return Err(IedError::Invalid("unexpected setting-group Write"));
            }
        };
        self.record();
        result.map(|_| ())
    }
    async fn describe(
        &mut self,
        reference: &DataReference,
    ) -> Result<TypeDescription, IedError<S::Error>> {
        self.lifecycle
            .preflight(CallerSettingGroupStep::Describe)
            .map_err(state_error)?;
        let id = self.adapter.client.mms_mut().variable_attributes(
            reference.object_name(),
            self.config.types,
            self.context.deadline_ms(),
        )?;
        self.admitted(CallerSettingGroupStep::Describe, id)?;
        let description = if let MmsClientEvent::Service {
            result: ServiceResult::VariableAttributes(attributes),
            ..
        } = self.response(id, self.context).await?
        {
            attributes.description
        } else {
            self.fail();
            return Err(IedError::Invalid("unexpected setting-group metadata"));
        };
        self.lifecycle.accept_value(id).map_err(state_error)?;
        self.record();
        Ok(description)
    }
    fn matches(
        &self,
        schema: BorrowedType<'_>,
        selection: &DataSelection,
        value: &Data<'_>,
    ) -> bool {
        let steps = selection.selection_steps();
        let access = match steps.as_slice() {
            [] => None,
            [step] => Some(BorrowedAlternateAccess::Selection(*step)),
            _ => Some(BorrowedAlternateAccess::Path(
                BorrowedAccessPath::from_slice(&steps),
            )),
        };
        schema
            .check_selected_value(
                access,
                BorrowedData::from_owned(value),
                self.config.types,
                self.config.data,
                self.adapter.client.limits,
            )
            .unwrap_or(false)
    }
    /// Read and validate one same-device SG/SE root against freshly queried metadata.
    /// # Errors
    /// Wrong scope/phase, metadata/value quota or type mismatch, peer or operation stop.
    pub async fn read(
        &mut self,
        reference: &DataReference,
    ) -> Result<OwnedData, IedError<S::Error>> {
        self.read_selected(&DataSelection::new(reference.clone()))
            .await
    }
    /// Read an explicit array/component path, validating it against the complete root schema.
    /// # Errors
    /// Wrong scope/phase, unsupported/out-of-range selection, malformed selected result or stop.
    pub async fn read_selected(
        &mut self,
        selection: &DataSelection,
    ) -> Result<OwnedData, IedError<S::Error>> {
        self.scope(selection.reference(), false)?;
        let schema = self.describe(selection.reference()).await?;
        self.read_schema(selection, BorrowedType::from_owned(&schema))
            .await
    }
    async fn read_schema(
        &mut self,
        selection: &DataSelection,
        schema: BorrowedType<'_>,
    ) -> Result<OwnedData, IedError<S::Error>> {
        self.scope(selection.reference(), false)?;
        self.lifecycle
            .preflight(CallerSettingGroupStep::Read)
            .map_err(state_error)?;
        let id = self
            .adapter
            .client
            .read_values(core::slice::from_ref(selection), self.context.deadline_ms())?;
        self.admitted(CallerSettingGroupStep::Read, id)?;
        let value = match self.response(id, self.context).await? {
            MmsClientEvent::Read { mut results, .. } if results.len() == 1 => {
                match results.remove(0) {
                    ReadResult::Success(value) => value,
                    ReadResult::Failure(code) => {
                        self.fail();
                        return Err(IedError::Access(code));
                    }
                }
            }
            _ => {
                self.fail();
                return Err(IedError::Invalid("unexpected setting-group value"));
            }
        };
        if !self.matches(schema, selection, &value.as_borrowed()) {
            self.fail();
            return Err(IedError::Invalid("setting-group value/schema"));
        }
        self.lifecycle.accept_value(id).map_err(state_error)?;
        self.record();
        Ok(value)
    }
    /// Validate metadata and stage one SE root. Refused local values consume no Write budget.
    /// # Errors
    /// Wrong scope/phase, exhausted budget, invalid value/schema, peer or operation stop.
    pub async fn stage(
        &mut self,
        reference: &DataReference,
        value: Data<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.stage_selected(&DataSelection::new(reference.clone()), value)
            .await
    }
    /// Stage an explicit array/component path, checking its range and selected value shape.
    /// # Errors
    /// Wrong scope/phase, quota, malformed/out-of-range selection, value mismatch or stop.
    pub async fn stage_selected(
        &mut self,
        selection: &DataSelection,
        value: Data<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.scope(selection.reference(), true)?;
        self.lifecycle
            .preflight(CallerSettingGroupStep::Stage)
            .map_err(state_error)?;
        let schema = self.describe(selection.reference()).await?;
        self.stage_schema(selection, value, BorrowedType::from_owned(&schema))
            .await
    }
    async fn stage_schema(
        &mut self,
        selection: &DataSelection,
        value: Data<'_>,
        schema: BorrowedType<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.scope(selection.reference(), true)?;
        self.lifecycle
            .preflight(CallerSettingGroupStep::Stage)
            .map_err(state_error)?;
        if !self.matches(schema, selection, &value) {
            return Err(IedError::Invalid("setting-group value/schema"));
        }
        self.source()?;
        self.context.checkpoint().map_err(MmsClientError::Stopped)?;
        let id = self.adapter.client.write_values(
            core::slice::from_ref(selection),
            alloc::vec![value],
            self.context.deadline_ms(),
        )?;
        self.admitted(CallerSettingGroupStep::Stage, id)?;
        self.write_response(id, self.context).await
    }
    /// Explicitly confirm once and read back selection; does not activate the group.
    /// # Errors
    /// Wrong phase, refusal, inconsistent readback, peer or operation stop.
    pub async fn confirm(&mut self) -> Result<(), IedError<S::Error>> {
        self.command(
            CallerSettingGroupStep::Confirm,
            SettingGroupCommand::ConfirmEdit,
            self.context,
        )
        .await?;
        self.status(self.context).await
    }
    /// Explicitly release selection and verify EditSG=0 with a separate cleanup context.
    /// This does not extend the deadline of any earlier request or undo confirmed values.
    /// # Errors
    /// Wrong phase, refusal, inconsistent readback, peer or cleanup stop.
    pub async fn release(
        &mut self,
        cleanup: OperationContext<'_>,
    ) -> Result<(), IedError<S::Error>> {
        self.command(
            CallerSettingGroupStep::Release,
            SettingGroupCommand::CancelEdit,
            cleanup,
        )
        .await?;
        self.status(cleanup).await
    }
}
impl<S: ByteStream, W: IedWake<S>> Drop for AsyncSettingGroupEdit<'_, '_, S, W> {
    fn drop(&mut self) {
        let state = self.lifecycle.recovery();
        if state.phase != CallerSettingGroupPhase::Complete {
            if state.pending.is_some()
                || state.selection_possible
                || state.staged_possible
                || state.confirmation_possible
            {
                self.adapter.client.mms_mut().disconnect();
            }
            self.fail();
        }
        self.record();
    }
}
