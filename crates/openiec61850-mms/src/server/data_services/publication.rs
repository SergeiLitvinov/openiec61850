//! Positive-reply admission and shared prepared model/journal/report publication.
use super::{
    BorrowedMmsRequest, BorrowedServerRequest, CallerMmsAccessPolicy, CallerMmsDataServiceError,
    CallerMmsLocalDataServices, CallerMmsServiceHandler, CallerNamedListManagementPolicy,
};
use crate::{
    caller_ied::report::CallerReportOutboxBatch,
    journal::CallerJournalStore,
    server::{CallerMmsJournalRecord, CallerMmsReportPublication},
    variable_access::{self, BorrowedVariableAccess, BorrowedWriteResults},
    writer,
};
mod named_logs;
impl<P: CallerMmsAccessPolicy + CallerNamedListManagementPolicy>
    CallerMmsLocalDataServices<'_, '_, '_, '_, '_, '_, '_, '_, P>
{
    /// Protected explicit/named Write across distinct journal owners, each shared by any number
    /// of routed LCBs, and original RCB windows. Reply and model/list authorization preflight
    /// before every reservation; a late refusal preserves every retained participant.
    /// # Errors
    /// Original service/model/policy limits, route/gate, producer, journal or report refusal.
    pub fn handle_service_buffered_routed_logs(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        group: crate::server::CallerMmsRoutedLogGroup<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, 0));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let crate::server::CallerMmsRoutedLogGroup {
            destinations,
            logs,
            pending,
        } = group;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let events = prepared
            .stage_report_events_routed_logs(now, targets, destinations, logs, pending)
            .map_err(CallerMmsDataServiceError::ReportRuntime)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |w| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                w,
            )
        })?;
        Ok((length, events))
    }
    /// Protected explicit/named Write with multiple original LCB producers sharing one journal
    /// and the original RCB windows. Reply/authorization preflight precedes every reservation.
    /// Producer order defines append order; IDs/keys share the journal's global namespace/order.
    /// Non-Write services retain ordinary model/list behavior without observing process clocks.
    /// # Errors
    /// Original reply/policy/model limits, control/projection, aggregate history or RCB refusal.
    pub fn handle_service_buffered_shared_log(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        group: crate::server::CallerMmsSharedLogGroup<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, 0));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let crate::server::CallerMmsSharedLogGroup {
            journal,
            logs,
            pending,
            journal_pending,
        } = group;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let events = prepared
            .stage_report_events_shared_log(now, targets, journal, logs, pending, journal_pending)
            .map_err(CallerMmsDataServiceError::ReportRuntime)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |w| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                w,
            )
        })?;
        Ok((length, events))
    }
    /// Protected ordinary/named Write with all original RCBs and independent conditional LCB
    /// history. Complete positive replies preflight before policy/preparation. Declared negatives
    /// must be paired through the existing responder. Non-Write data/list services do not observe
    /// report/log clocks. Drain a saved ACK without replaying the committed transaction.
    /// # Errors
    /// Existing service/profile/policy, any stream/log projection/window/time or history refusal.
    pub fn handle_service_buffered_group_lcb(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        log: crate::server::CallerMmsLogEventTarget<'_, '_, '_, '_, '_, '_, '_>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        self.handle_service_buffered_group_lcbs(
            request,
            output,
            targets,
            now,
            &mut [log],
            &mut [None],
        )
    }
    /// Protected ordinary/named Write with several distinct original LCB/journal destinations.
    /// Positive reply and model authorization preflight precede shared multi-log/RCB admission.
    /// Each participating pending slot must be None; the transaction clears its prefix on return.
    /// Non-Write requests retain ordinary data/list behavior without observing process clocks.
    /// # Errors
    /// Reply/model/policy, scratch, projection, any report window or any journal refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original request, source identities, runtime/log owners and scratch explicit"
    )]
    fn handle_service_buffered_logs<'work, 'name, 'slots, 'memory>(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        sources: Option<
            &[(
                crate::server::CallerNamedListIdentity,
                crate::server::CallerMmsRcbBinding<'_>,
            )],
        >,
        logs: &'work mut [crate::server::CallerMmsLogEventTarget<
            '_,
            'name,
            'slots,
            'memory,
            '_,
            '_,
            '_,
        >],
        pending: &mut [Option<
            crate::server::CallerMmsPreparedLogEvent<'work, 'name, 'slots, 'memory>,
        >],
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, 0));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let events = match sources {
            Some(sources) => {
                let resolved = sources.iter().map(|(identity, binding)| {
                    self.lists
                        .bind(*identity, self.association)
                        .map(|dataset| (dataset, *binding))
                        .map_err(crate::server::CallerMmsReportProvenanceError::Dataset)
                });
                prepared
                    .stage_named_report_events_lcbs_resolved(now, targets, resolved, logs, pending)
            }
            None => prepared.stage_report_events_lcbs(now, targets, logs, pending),
        }
        .map_err(CallerMmsDataServiceError::ReportRuntime)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |writer| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                writer,
            )
        })?;
        Ok((length, events))
    }
    /// Preflight the whole positive reply, prepare protected ordinary/named Write candidates,
    /// detect declared events and commit model, optional history and RCB BufTm values together.
    /// Non-Write services use normal model/list dispatch and do not observe RCB time or events.
    /// Pair with the existing finite negative responder before any policy or mutation.
    /// Application bindings supply original Write positions, declarations and update footprints.
    /// Saved replies must drain without redispatching this mutation.
    /// # Errors
    /// Existing reply/model/access limits, malformed event binding or runtime/window/history refusal.
    pub fn handle_service_buffered(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        runtime: &mut crate::server::CallerMmsReportRuntime<'_, '_, '_>,
        now: u64,
        staging: crate::server::CallerMmsReportEventStaging<'_, '_, '_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        let mut targets = [crate::server::CallerMmsReportEventTarget::new(
            runtime, staging,
        )];
        self.handle_service_buffered_group(request, output, &mut targets, now, journal)
    }
    /// Protected ordinary/named Write with atomic event admission across distinct original RCBs
    /// and optional history. Every stream sees one prepared model transaction; no stream is
    /// committed if a later stream/history refuses. Complete reply preflight precedes policy.
    /// Non-Write services use normal model/list dispatch without observing any report clock.
    /// Pair declared negatives with the existing responder; drain saved ACKs without replay.
    /// # Errors
    /// Existing reply/model/access limits, any stream binding/window or history refusal.
    pub fn handle_service_buffered_group(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, 0));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let events = prepared
            .stage_report_events(now, targets, journal)
            .map_err(CallerMmsDataServiceError::ReportRuntime)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |writer| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                writer,
            )
        })?;
        Ok((length, events))
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "Keep original protected request, runtime, dataset/revision and journal ownership explicit"
    )]
    /// Protected explicit/named Write into one version-qualified original report window. Resolve
    /// and pin the expected retained definition within the same service call. Exact Write-source
    /// membership, model version and original RCB revision are admitted before model/window commit.
    /// Non-Write services retain normal dispatch; definition changes invalidate later named capture.
    /// # Errors
    /// Reply/policy/model/list/provenance/window/history refusal; retained participants stay intact.
    pub fn handle_service_buffered_named(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        target: &mut crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>,
        now: u64,
        identity: crate::server::CallerNamedListIdentity,
        binding: crate::server::CallerMmsRcbBinding<'_>,
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        self.handle_service_buffered_named_group(
            request,
            output,
            core::slice::from_mut(target),
            now,
            &[(identity, binding)],
            journal,
        )
    }
    /// Protected explicit/named Write into several version-qualified original report windows.
    /// Each source identity is resolved under the same immutable original-registry borrow;
    /// target order and source count must match exactly. One shared model transaction admits
    /// every source/window and optional journal before committing any retained participant.
    /// Positive reply capacity is checked before policy; non-Write uses normal data/list dispatch.
    /// # Errors
    /// Complete reply, authorization/model, stale/private source, mapping/window or journal refusal.
    pub fn handle_service_buffered_named_group(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        targets: &mut [crate::server::CallerMmsReportEventTarget<'_, '_, '_, '_, '_, '_, '_>],
        now: u64,
        sources: &[(
            crate::server::CallerNamedListIdentity,
            crate::server::CallerMmsRcbBinding<'_>,
        )],
        journal: Option<(
            &mut CallerJournalStore<'_, '_, '_>,
            CallerMmsJournalRecord<'_>,
        )>,
    ) -> Result<(usize, usize), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, 0));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let sources = sources.iter().map(|(identity, binding)| {
            self.lists
                .bind(*identity, self.association)
                .map(|dataset| (dataset, *binding))
                .map_err(crate::server::CallerMmsReportProvenanceError::Dataset)
        });
        let events = prepared
            .stage_named_report_events_resolved(now, targets, sources, journal)
            .map_err(CallerMmsDataServiceError::ReportRuntime)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |writer| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                writer,
            )
        })?;
        Ok((length, events))
    }
    /// Preflight the complete reply, prepare ordinary/named Write candidates and atomically
    /// derive/publish all planned reports with model and journal. No report value is supplied by
    /// the application; mapping/metadata/triggers remain explicit. Non-Write uses normal dispatch.
    /// Declared negatives must also be preflighted by the paired negative responder. Refusal
    /// preserves retained participants/output; scratch, spare bytes and valid clocks may change.
    /// Saved replies must recover without redispatching the mutation.
    /// # Errors
    /// Reply/workspace, model/policy/visibility, mapped projection/encoding or publication refusal.
    pub fn handle_service_candidate_published(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
        reports: crate::server::CallerMmsCandidatePublication<'_, '_, '_, '_, '_, '_>,
    ) -> Result<(usize, Option<CallerReportOutboxBatch>), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, None));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let crate::server::CallerMmsCandidatePublication {
            outbox,
            plans,
            projection,
            encoding,
            values,
            packets,
            inclusion,
            lengths,
            now,
        } = reports;
        let receipt = prepared
            .publish_logged_candidate_reports(
                journal, record, outbox, plans, projection, encoding, values, packets, inclusion,
                lengths, now,
            )
            .map_err(CallerMmsDataServiceError::CandidatePublication)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |writer| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                writer,
            )
        })?;
        Ok((length, receipt))
    }
    /// Dispatch a protected explicit/named Write with one atomic journal/report publication.
    /// The whole success reply is preflighted before staging or policy; negative profiles must
    /// also be preflighted by the existing paired negative responder when used. Non-Write services
    /// retain normal dispatch, return no batch receipt and do not touch journal/outbox metadata.
    ///
    /// Application-supplied report packets/metadata must describe its intended data-set event;
    /// this method does not infer triggers, derive selected-leaf mappings or own RCB counters.
    /// For direct construction from complete final candidates, use the model's prepared API.
    /// Every Result failure preserves model, retained history, existing reports and output.
    /// Scratch, spare journal/report bytes, policy effects and valid report clock observations
    /// can change. A prepared wire reply must be retried without redispatching this mutation.
    /// # Errors
    /// Existing service/result/output preflight, visibility/access/model, journal or batch refusal.
    pub fn handle_service_published(
        &mut self,
        request: BorrowedServerRequest<'_>,
        output: &mut [u8],
        journal: &mut CallerJournalStore<'_, '_, '_>,
        record: CallerMmsJournalRecord<'_>,
        reports: CallerMmsReportPublication<'_, '_, '_, '_>,
    ) -> Result<(usize, Option<CallerReportOutboxBatch>), CallerMmsDataServiceError> {
        let BorrowedMmsRequest::Write(write) = request.value else {
            return self.handle_service(request, output).map(|n| (n, None));
        };
        self.preflight_write_reply(request.invoke_id, write.values.len(), output.len())?;
        let prepared = match write.variables {
            BorrowedVariableAccess::ListOfVariables(variables) => {
                self.model.prepare_selected_authorized_write(
                    variables,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
            BorrowedVariableAccess::VariableListName(name) => {
                self.lists.prepare_named_selected_authorized_write(
                    self.model,
                    name,
                    self.association,
                    write.values,
                    self.limits.write,
                    self.buffers.write_scratch,
                    self.policy,
                )?
            }
        };
        let receipt = prepared
            .publish_logged_reports(journal, record, reports)
            .map_err(CallerMmsDataServiceError::Publication)?;
        let results =
            BorrowedWriteResults::from_slice(&self.buffers.write_results[..write.values.len()]);
        let capacity = output.len().min(self.limits.read.max_response_bytes);
        let length = writer::encode_into(&mut output[..capacity], |writer| {
            variable_access::borrowed::encode_write_response(
                request.invoke_id,
                results,
                self.limits.variables,
                writer,
            )
        })?;
        Ok((length, receipt))
    }
}
