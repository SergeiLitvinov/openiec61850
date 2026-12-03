//! Reference-oriented caller-memory IED client over the existing typed MMS association.
//! Bounded data/list, report/RCB, control, settings, file and complete journal workflows.
//! IEC mapping is PROVISIONAL, with the same conservative grammar as the owned client.
pub mod control;
pub mod files;
pub mod lcb;
pub mod logs;
pub mod rcb;
pub mod report;
pub mod settings;
use crate::{
    data::{BorrowedData, BorrowedDataValues},
    data_reference::{
        CallerDataReference, CallerDataSetReference, FunctionalConstraint, ReferenceSliceError,
    },
    runner::{
        BorrowedMmsClient, BorrowedMmsRequest, BorrowedMmsResponse, CallerMmsPollError,
        CallerMmsPollTurn, MmsResponseLimits, TypedMmsClientError,
    },
    variable_access::{
        BorrowedAlternateAccess, BorrowedDeleteNamedVariableListRequest, BorrowedNamedVariableList,
        BorrowedObjectNames, BorrowedReadRequest, BorrowedVariableAccess,
        BorrowedVariableSpecification, BorrowedVariables, BorrowedWriteRequest, DeleteScope,
        VariableAccessLimits,
    },
};
use core::{error::Error, fmt};
use openiec61850_platform::{ByteStream, OperationContext};

/// Reference mapping or existing typed MMS admission failure.
#[derive(Debug, Eq, PartialEq)]
pub enum CallerIedClientError<E> {
    /// Invalid reference, identifier quota or insufficient complete item workspace.
    Reference(ReferenceSliceError),
    /// Original association, invoke-policy, encoding, capacity or queue failure.
    Mms(TypedMmsClientError<E>),
    /// IEC segment field, shape or member quota failure after MMS envelope validation.
    Report(report::ReportError),
    /// Shared SGCB scalar/status profile admission failure.
    SettingGroup(settings::SettingGroupError),
    /// Control schema/payload/termination admission failure.
    Control(control::CallerControlError),
    /// Report-control address/class/scalar admission failure.
    ReportControl(rcb::CallerRcbError),
}
impl<E> From<ReferenceSliceError> for CallerIedClientError<E> {
    fn from(value: ReferenceSliceError) -> Self {
        Self::Reference(value)
    }
}
impl<E> From<TypedMmsClientError<E>> for CallerIedClientError<E> {
    fn from(value: TypedMmsClientError<E>) -> Self {
        Self::Mms(value)
    }
}
impl<E> From<rcb::CallerRcbError> for CallerIedClientError<E> {
    fn from(value: rcb::CallerRcbError) -> Self {
        Self::ReportControl(value)
    }
}
impl<E> From<report::ReportError> for CallerIedClientError<E> {
    fn from(value: report::ReportError) -> Self {
        Self::Report(value)
    }
}
impl<E: fmt::Display> fmt::Display for CallerIedClientError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reference(error) => error.fmt(f),
            Self::Mms(error) => error.fmt(f),
            Self::Report(error) => error.fmt(f),
            Self::ReportControl(error) => error.fmt(f),
            Self::Control(error) => error.fmt(f),
            Self::SettingGroup(error) => error.fmt(f),
        }
    }
}
impl<E: Error + 'static> Error for CallerIedClientError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Reference(error) => Some(error),
            Self::Mms(error) => Some(error),
            Self::Report(error) => Some(error),
            Self::ReportControl(error) => Some(error),
            Self::Control(error) => Some(error),
            Self::SettingGroup(error) => Some(error),
        }
    }
}

/// Owns the original typed client plus one caller-provided temporary mapped-item workspace.
/// The lower stack, operation slots, invoke policy and negotiated association are preserved.
/// Configure `CallerMmsInvokeSequence` before attachment for these automatically numbered
/// operations. Requests encode synchronously; neither source references, selections nor values
/// are retained after successful admission. Workspace reuse cannot change queued requests.
/// No allocator, transport owner, task, sleep, automatic retry or reconnect is installed.
/// Use `mms_mut` for explicit association/bootstrap, discovery, protected bound sessions,
/// reports, reverse services and cleanup. This is not yet the full no-allocator IED runtime.
pub struct CallerIedClient<'policy, 'memory, 'operations, 'reference> {
    client: BorrowedMmsClient<'policy, 'memory, 'operations>,
    limits: VariableAccessLimits,
    item: &'reference mut [u8],
}
impl<'p, 'm, 'o, 'r> CallerIedClient<'p, 'm, 'o, 'r> {
    /// Adopt a typed client before or after association without resetting any storage or IDs.
    /// A zero-length workspace is valid for operations that do not map references.
    /// Each mapped operation rejects insufficient storage before MMS admission.
    pub fn from_mms(
        client: BorrowedMmsClient<'p, 'm, 'o>,
        limits: VariableAccessLimits,
        item: &'r mut [u8],
    ) -> Self {
        Self {
            client,
            limits,
            item,
        }
    }
    /// Explicit access to the same original association, not a detached connection.
    pub fn mms_mut(&mut self) -> &mut BorrowedMmsClient<'p, 'm, 'o> {
        &mut self.client
    }
    /// Inspect original operation metadata, negotiation and retained invoke policy.
    pub fn mms(&self) -> &BorrowedMmsClient<'p, 'm, 'o> {
        &self.client
    }
    /// Return the unchanged association owners and temporary mapping workspace.
    /// Pending requests, original deadlines and fences remain in the returned typed client.
    pub fn into_parts(self) -> (BorrowedMmsClient<'p, 'm, 'o>, &'r mut [u8]) {
        (self.client, self.item)
    }
    /// Perform one bounded device exchange/event turn on the existing stack.
    /// # Errors
    /// Transport/checkpoint or protocol failure. Pending ownership remains for explicit cleanup.
    pub fn poll_next<S: ByteStream>(
        &mut self,
        stream: &mut S,
        context: OperationContext<'_>,
    ) -> Result<CallerMmsPollTurn<'_>, CallerMmsPollError<S::Error>> {
        self.client.poll_next(stream, context)
    }
    /// Admit the retained response using original request metadata and retire its ID on success.
    /// Values borrow receive storage and must be inspected before another polling turn.
    /// # Errors
    /// Same correlation, complete-response, deadline and quota checks as the typed MMS client.
    pub fn accept_response<E>(
        &mut self,
        now: u64,
        limits: MmsResponseLimits,
    ) -> Result<BorrowedMmsResponse<'_>, TypedMmsClientError<E>> {
        self.client.accept_response(now, limits)
    }
    /// Validate the retained unsolicited MMS envelope, then interpret a complete IEC segment.
    /// Does not change pending requests, deadlines or invoke fences. The view borrows retained
    /// receive bytes; inspect/copy it before polling again. Segment assembly, continuity and RCB
    /// association/provenance remain explicit, and a GI acknowledgement is not GI data delivery.
    /// A retained segment prevents overwriting the original receive buffer:
    /// ```compile_fail
    /// use core::convert::Infallible;
    /// use openiec61850_mms::{CallerIedClient, caller_ied::report::ReportClass};
    /// fn cannot_overwrite(client: &mut CallerIedClient<'_, '_, '_, '_>) {
    ///     let report = client.accept_report::<Infallible>(
    ///         Default::default(), ReportClass::Unbuffered, 4).unwrap();
    ///     client.mms_mut().cancel::<Infallible>(7).unwrap();
    ///     assert_eq!(report.members().len(), 4);
    /// }
    /// ```
    /// # Errors
    /// Existing MMS state/envelope/recursive Data quotas, or IEC field/member validation.
    pub fn accept_report<E>(
        &self,
        limits: crate::variable_access::information_report::InformationReportLimits,
        class: report::ReportClass,
        max_members: usize,
    ) -> Result<report::CallerIedReport<'_>, CallerIedClientError<E>> {
        Ok(report::CallerIedReport::decode(
            self.client.accept_information_report(limits)?,
            class,
            max_members,
        )?)
    }
    /// Validate and retain the current report PDU in an independent caller-owned assembler.
    /// No pending ID/deadline changes. A completed snapshot no longer borrows this client.
    /// Missing/inactive DATA leaves assembly unchanged; malformed/quota/discontinuous input
    /// resets unfinished assembly. Completed results require explicit reset before new input.
    /// Bind the correct RCB/association externally and reset on reconnect/cancellation/timeout.
    /// # Errors
    /// Existing DATA state failure or assembly envelope/segment/storage/continuity failure.
    pub fn accept_report_into<E>(
        &self,
        assembler: &mut report::CallerReportAssembler<'_, '_, '_>,
    ) -> Result<report::CallerReportAssemblyState, CallerIedClientError<E>> {
        Ok(assembler.push(self.client.received_payload()?)?)
    }
    /// Admit retained report DATA into an explicitly bound caller-owned stream.
    /// The application supplies the original association epoch; wrong epoch/stream or
    /// busy publication preserves retained stream state. Completed snapshots no longer
    /// borrow this client. No outgoing ID/deadline/fence changes or automatic GI/reconnect.
    /// # Errors
    /// Existing DATA state failure or stream binding/assembly/continuity admission error.
    pub fn accept_report_stream<E>(
        &self,
        epoch: u64,
        stream: &mut report::CallerReportStream<'_, '_, '_, '_, '_>,
    ) -> Result<report::CallerReportDelivery, CallerIedClientError<E>> {
        Ok(stream.push_for(epoch, self.client.received_payload()?)?)
    }
    /// Admit retained report DATA into a bounded caller-owned completed-delivery queue.
    /// Full/global-byte pressure preserves all queue state and outgoing operations. Release
    /// a delivery and retry the retained PDU before polling to avoid losing that packet.
    /// Association epochs, stream metadata and consumer scheduling remain caller-owned.
    /// # Errors
    /// Existing DATA state failure or queue/routing/assembly/continuity admission failure.
    pub fn accept_report_queue<E>(
        &self,
        epoch: u64,
        queue: &mut report::CallerReportQueue<'_, '_, '_, '_, '_, '_>,
    ) -> Result<report::CallerReportDelivery, CallerIedClientError<E>> {
        Ok(queue.push_for(epoch, self.client.received_payload()?)?)
    }
    /// Route retained report DATA by RptID into one declared caller-owned stream queue.
    /// Uses configured class widths, independent continuity and reception/storage budgets.
    /// No outgoing ID/deadline/fence changes. Unknown streams/epochs preserve all queues;
    /// retry retained DATA before polling after relieving selected-queue pressure.
    /// # Errors
    /// Existing DATA state failure or routing/selected-queue admission failure.
    pub fn accept_report_router<E>(
        &self,
        epoch: u64,
        router: &mut report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<report::CallerReportRoute, CallerIedClientError<E>> {
        Ok(router.push_for(epoch, self.client.received_payload()?)?)
    }
    /// Route original retained DATA with an injected clock and a fixed report assembly deadline.
    /// Does not retire a pending request, extend its deadline or consume the retained PDU.
    /// Relieve pressure or explicitly expire partial tails before polling for another packet.
    /// Epoch and binding provenance remain the application's responsibility.
    /// # Errors
    /// Original DATA, routing, clock/deadline or selected-queue admission failure.
    pub fn accept_report_router_with_deadline<E>(
        &self,
        epoch: u64,
        router: &mut report::CallerReportRouter<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<report::CallerReportRoute, CallerIedClientError<E>> {
        Ok(router.push_with_deadline(epoch, self.client.received_payload()?, now, deadline)?)
    }
    /// Copy original retained DATA into a single-publication stream with fixed assembly deadline.
    /// Request IDs/deadlines are unchanged; epoch/binding provenance remains external.
    /// # Errors
    /// Missing DATA, clock/deadline or original stream admission failure.
    pub fn accept_report_stream_with_deadline<E>(
        &self,
        epoch: u64,
        stream: &mut report::CallerReportStream<'_, '_, '_, '_, '_>,
        now: u64,
        deadline: u64,
    ) -> Result<report::CallerReportDelivery, CallerIedClientError<E>> {
        Ok(stream.push_with_deadline(epoch, self.client.received_payload()?, now, deadline)?)
    }
    /// Read one explicitly addressed RP/BR attribute on the original association.
    /// Decode a successful scalar with CallerRcbValue::read before receive reuse.
    /// # Errors
    /// RCB mapping/class/workspace or original MMS admission failure; no fresh ID on rejection.
    pub fn read_report_control<E>(
        &mut self,
        reference: rcb::CallerRcbReference<'_>,
        attribute: rcb::CallerRcbAttribute,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let name =
            reference.attribute_into(attribute, self.limits.max_identifier_length, self.item)?;
        let variables = [BorrowedVariableSpecification {
            name,
            alternate_access: None,
        }];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
            }),
            self.limits,
        )?)
    }
    /// Write a checked RCB scalar; polling returns ordinary per-member MMS outcomes.
    /// No implicit ownership/enable/GI/purge/retry. Cancellation/timeout may leave remote
    /// outcome uncertain; explicitly reconcile or release the original association.
    /// # Errors
    /// Read-only/class/workspace/value or original MMS admission failure; no fresh ID on rejection.
    pub fn write_report_control<E>(
        &mut self,
        reference: rcb::CallerRcbReference<'_>,
        value: rcb::CallerRcbValue<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let data = value.as_write()?;
        let name = reference.attribute_into(
            value.attribute(),
            self.limits.max_identifier_length,
            self.item,
        )?;
        let variables = [BorrowedVariableSpecification {
            name,
            alternate_access: None,
        }];
        let values = [data];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
                values: BorrowedDataValues::from_slice(&values),
            }),
            self.limits,
        )?)
    }
    /// Identify without reconnecting or replacing the invoke policy.
    /// # Errors
    /// Fresh-ID policy, association, capacity, encoding or lower admission failure.
    pub fn identify<E>(&mut self, deadline: u64) -> Result<u32, CallerIedClientError<E>> {
        Ok(self
            .client
            .queue_next(deadline, BorrowedMmsRequest::Identify, self.limits)?)
    }
    /// Request the peer's MMS status.
    /// # Errors
    /// Fresh-ID policy, association, capacity, encoding or lower admission failure.
    pub fn status<E>(
        &mut self,
        extended: bool,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        Ok(self
            .client
            .queue_next(deadline, BorrowedMmsRequest::Status(extended), self.limits)?)
    }
    /// Read one IEC data reference and explicit FC.
    /// # Errors
    /// Reference/workspace or original MMS admission failure; no fresh ID is consumed on failure.
    pub fn read_value<E>(
        &mut self,
        reference: &str,
        fc: FunctionalConstraint,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        self.read_selected(reference, fc, None, deadline)
    }
    /// Query the complete root type of one explicitly addressed value.
    /// AlternateAccess projection belongs to the subsequent Read/Write, not this service.
    /// # Errors
    /// Reference/workspace, type quotas or original MMS request admission.
    pub fn value_attributes<E>(
        &mut self,
        reference: &str,
        fc: FunctionalConstraint,
        types: crate::variable_access::type_description::TypeLimits,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataReference::parse_into(
            reference,
            fc,
            self.limits.max_identifier_length,
            self.item,
        )?;
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::GetVariableAccessAttributes {
                name: mapped.object_name(),
                limits: types,
            },
            self.limits,
        )?)
    }
    /// Read one reference with explicit existing AlternateAccess, including arrays/branches.
    /// # Errors
    /// Reference/workspace, selection, request quotas or original MMS admission failure.
    pub fn read_selected<E>(
        &mut self,
        reference: &str,
        fc: FunctionalConstraint,
        selection: Option<BorrowedAlternateAccess<'_>>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataReference::parse_into(
            reference,
            fc,
            self.limits.max_identifier_length,
            self.item,
        )?;
        let variables = [BorrowedVariableSpecification {
            name: mapped.object_name(),
            alternate_access: selection,
        }];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result: false,
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
            }),
            self.limits,
        )?)
    }
    /// Write one value; an expired or cancelled mutation may have an unknown remote outcome.
    /// # Errors
    /// Reference/workspace, Data/selection quotas or original MMS admission failure.
    pub fn write_value<E>(
        &mut self,
        reference: &str,
        fc: FunctionalConstraint,
        value: BorrowedData<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        self.write_selected(reference, fc, None, value, deadline)
    }
    /// Write one explicit selected reference; selections and value storage are ephemeral.
    /// # Errors
    /// Reference/workspace, Data/selection quotas or original MMS admission failure.
    pub fn write_selected<E>(
        &mut self,
        reference: &str,
        fc: FunctionalConstraint,
        selection: Option<BorrowedAlternateAccess<'_>>,
        value: BorrowedData<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataReference::parse_into(
            reference,
            fc,
            self.limits.max_identifier_length,
            self.item,
        )?;
        let variables = [BorrowedVariableSpecification {
            name: mapped.object_name(),
            alternate_access: selection,
        }];
        let values = [value];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
                    &variables,
                )),
                values: BorrowedDataValues::from_slice(&values),
            }),
            self.limits,
        )?)
    }
    /// Read an ordered caller-owned set of independently mapped references/selections.
    /// # Errors
    /// Variable/selection quotas or original MMS admission failure.
    pub fn read_values<E>(
        &mut self,
        variables: BorrowedVariables<'_>,
        specification_with_result: bool,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result,
                variables: BorrowedVariableAccess::ListOfVariables(variables),
            }),
            self.limits,
        )?)
    }
    /// Write an ordered set; per-member outcomes retain their original response order.
    /// # Errors
    /// Count, Data/selection quotas or original MMS admission failure.
    pub fn write_values<E>(
        &mut self,
        variables: BorrowedVariables<'_>,
        values: BorrowedDataValues<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::ListOfVariables(variables),
                values,
            }),
            self.limits,
        )?)
    }
    /// Read the peer's current named DataSet. No membership/version snapshot is inferred.
    /// # Errors
    /// DataSet mapping/workspace or original MMS admission failure.
    pub fn read_data_set<E>(
        &mut self,
        reference: &str,
        specification_with_result: bool,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataSetReference::parse_into(
            reference,
            self.limits.max_identifier_length,
            self.item,
        )?;
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Read(BorrowedReadRequest {
                specification_with_result,
                variables: BorrowedVariableAccess::VariableListName(mapped.object_name()),
            }),
            self.limits,
        )?)
    }
    /// Write the peer's current named DataSet; detached membership is not assumed authoritative.
    /// # Errors
    /// DataSet mapping/workspace, value quotas or original MMS admission failure.
    pub fn write_data_set<E>(
        &mut self,
        reference: &str,
        values: BorrowedDataValues<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataSetReference::parse_into(
            reference,
            self.limits.max_identifier_length,
            self.item,
        )?;
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::Write(BorrowedWriteRequest {
                variables: BorrowedVariableAccess::VariableListName(mapped.object_name()),
                values,
            }),
            self.limits,
        )?)
    }
    /// Define a named DataSet with ordered ephemeral member references/selections.
    /// # Errors
    /// DataSet mapping/workspace, definition quotas or original MMS admission failure.
    pub fn create_data_set<E>(
        &mut self,
        reference: &str,
        variables: BorrowedVariables<'_>,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataSetReference::parse_into(
            reference,
            self.limits.max_identifier_length,
            self.item,
        )?;
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::DefineNamedVariableList(BorrowedNamedVariableList {
                name: mapped.object_name(),
                variables,
            }),
            self.limits,
        )?)
    }
    /// Obtain named-list attributes without retaining or guessing membership provenance.
    /// # Errors
    /// DataSet mapping/workspace or original MMS admission failure.
    pub fn data_set_attributes<E>(
        &mut self,
        reference: &str,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataSetReference::parse_into(
            reference,
            self.limits.max_identifier_length,
            self.item,
        )?;
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::GetNamedVariableListAttributes(mapped.object_name()),
            self.limits,
        )?)
    }
    /// Delete exactly one named DataSet in its explicit domain/association scope.
    /// # Errors
    /// DataSet mapping/workspace or original MMS admission failure.
    pub fn delete_data_set<E>(
        &mut self,
        reference: &str,
        deadline: u64,
    ) -> Result<u32, CallerIedClientError<E>> {
        let mapped = CallerDataSetReference::parse_into(
            reference,
            self.limits.max_identifier_length,
            self.item,
        )?;
        let names = [mapped.object_name()];
        Ok(self.client.queue_next(
            deadline,
            BorrowedMmsRequest::DeleteNamedVariableList(BorrowedDeleteNamedVariableListRequest {
                scope: DeleteScope::Specific,
                names: BorrowedObjectNames::from_slice(&names),
                domain: None,
            }),
            self.limits,
        )?)
    }
}
