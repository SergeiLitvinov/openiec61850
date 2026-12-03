//! Original caller-memory service families for the explicitly bounded lab model.
use super::{LabPolicy, control, model};
use openiec61850_mms::{
    caller_ied::rcb::{CallerRcbAttribute, UrcbAttribute},
    data::BorrowedData,
    journal::*,
    runner::{BorrowedMmsRequest, BorrowedMmsRunner},
    server::{control_service::*, setting_group::*, *},
    variable_access::*,
};
use openiec61850_platform::embedded_ip::CallerIpError;

pub const MAX_ITEMS: usize = 8;
pub const HISTORY: usize = 8;
/// Retained records and wire replies share the explicitly selected lab profile.
pub fn journal_limits() -> CallerJournalStoreLimits {
    CallerJournalStoreLimits {
        entries: JournalLimits {
            encoding: JournalVariableEncoding::ContextTagged,
            ..Default::default()
        },
        ..Default::default()
    }
}
pub type Reports<'s, 'm> =
    [CallerMmsInstalledReport<'static, 's, 'static, 'm>; model::REPORT_COUNT];
pub struct Permit;
impl CallerMmsRcbAccessPolicy for Permit {
    fn authorize_read_control(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: openiec61850_mms::caller_ied::rcb::CallerRcbReference<'_>,
    ) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsRcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: usize,
        _: CallerRcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
    fn authorize_named_list(
        &mut self,
        _: CallerMmsRcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
}
impl CallerMmsLcbAccessPolicy for Permit {
    fn authorize_metadata(&mut self, _: CallerMmsLcbServiceContext, _: ObjectName<'_>) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerMmsLcbServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_attribute(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbAttribute,
        _: Option<BorrowedData<'_>>,
    ) -> bool {
        true
    }
    fn authorize_named_list(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
    fn authorize_read_structure(
        &mut self,
        _: CallerMmsLcbServiceContext,
        _: usize,
        _: CallerMmsLcbReadTarget,
    ) -> bool {
        true
    }
}
impl CallerSettingServicePolicy for Permit {
    fn authorize_metadata(&mut self, _: CallerSettingServiceContext, _: ObjectName<'_>) -> bool {
        true
    }
    fn authorize_batch(&mut self, _: CallerSettingServiceContext, _: bool, _: usize) -> bool {
        true
    }
    fn authorize_member(&mut self, _: CallerSettingServiceAccess<'_>) -> bool {
        true
    }
    fn authorize_named_list(
        &mut self,
        _: CallerSettingServiceContext,
        _: bool,
        _: CallerNamedList<'_>,
    ) -> bool {
        true
    }
}
impl CallerJournalAccessPolicy for Permit {
    fn authorize_read(&mut self, _: CallerJournalReadAccess<'_>) -> bool {
        true
    }
    fn authorize_entry(&mut self, _: CallerJournalEntryAccess<'_>) -> bool {
        true
    }
}

/// All service views are temporary; original runtimes remain owned by the device loop.
#[allow(clippy::too_many_arguments)]
pub fn dispatch(
    runner: &mut BorrowedMmsRunner<'_, '_>,
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    lists: &mut CallerNamedListRegistry<'_, '_>,
    reports: &mut Reports<'_, '_>,
    log: &mut CallerMmsInstalledLog<'_>,
    journal: &CallerJournalStore<'_, '_, '_>,
    settings: &mut CallerMmsSettingServiceGroup<'_, '_>,
    controls: &mut CallerMmsControlGroup<'_, '_, '_>,
    output: &mut control::LabOutput,
    association: CallerMmsReportAssociation,
    now: u64,
    reply: &mut [u8],
    mut buffered: Option<(&mut CallerBrcbReportRuntime<'_, '_>, CallerBrcbPrincipal)>,
) -> bool {
    let mut ordinary_bytes = [[0; 256]; MAX_ITEMS];
    let mut ordinary = ordinary_bytes
        .each_mut()
        .map(|v| CallerMmsWriteBuffer::new(v));
    let mut ordinary_results = [WriteResult::Success; MAX_ITEMS];
    let mut policy = LabPolicy { specialized: true };
    let mut limits = CallerMmsDataServiceLimits::default();
    limits.variables.max_items = MAX_ITEMS;
    limits.read.max_response_bytes = runner.transmit_pdu_limit().min(reply.len());
    let mut local = CallerMmsLocalDataServices::new(
        model,
        lists,
        association.id,
        &mut policy,
        CallerMmsDataServiceBuffers {
            write_scratch: &mut ordinary,
            write_results: &mut ordinary_results,
        },
        limits,
    )
    .unwrap_or_else(|_| panic!("IED services"));
    let mut typed_limits = local.service_limits();
    typed_limits.services.journal.encoding = JournalVariableEncoding::ContextTagged;
    let mut r_policies: [Permit; model::REPORT_COUNT] = core::array::from_fn(|_| Permit);
    let mut r_policies = r_policies.iter_mut();
    let mut endpoints = reports.each_mut().map(|r| {
        let endpoint = CallerMmsRcbService::new(
            &mut r.runtime,
            r.binding,
            CallerMmsRcbServiceContext { association, now },
            CallerMmsRcbServiceWorkspace {
                attributes: &mut [],
                commands: &mut [],
                results: &mut [],
            },
            r_policies.next().unwrap(),
            Default::default(),
        )
        .unwrap_or_else(|_| panic!("IED services"));
        if r.binding.reference.class()
            == openiec61850_mms::caller_ied::report::ReportClass::Buffered
        {
            if let Some((history, principal)) = buffered.take() {
                return endpoint
                    .with_brcb_history(history, principal)
                    .unwrap_or_else(|_| panic!("IED buffered binding"));
            }
        }
        endpoint
    });
    let attribute = CallerRcbAttribute::Unbuffered(UrcbAttribute::ReportEnabled);
    let mut targets = [CallerMmsRcbGroupTarget {
        endpoint: 0,
        target: CallerMmsRcbReadTarget::Attribute(attribute),
    }; MAX_ITEMS];
    let mut commands = [CallerMmsReportCommand::Reserve(false); MAX_ITEMS];
    let mut candidates = [const { None }; model::REPORT_COUNT];
    let mut results = [WriteResult::Success; MAX_ITEMS];
    let mut report_group = CallerMmsRcbGroupService {
        endpoints: &mut endpoints,
        workspace: CallerMmsRcbGroupWorkspace {
            targets: &mut targets,
            commands: &mut commands,
            candidates: &mut candidates,
            results: &mut results,
        },
    };
    let mut lp = Permit;
    let mut log_candidates = [log.control.clone()];
    let mut log_endpoints = [CallerMmsLcbService::new(
        &mut log.control,
        journal,
        log.binding,
        CallerMmsLcbServiceContext { association, now },
        CallerMmsLcbServiceWorkspace {
            attributes: &mut [],
            commands: &mut [],
            results: &mut [],
        },
        &mut lp,
        Default::default(),
    )
    .unwrap_or_else(|_| panic!("IED services"))
    .with_metadata(CallerMmsLcbMetadata {
        maximum_entry_id: 8,
        includes_date: true,
    })
    .unwrap_or_else(|_| panic!("IED metadata"))];
    let mut log_targets = [CallerMmsLcbGroupTarget {
        endpoint: 0,
        target: CallerMmsLcbReadTarget::Attribute(CallerMmsLcbAttribute::Enabled),
    }; MAX_ITEMS];
    let mut log_bytes = [[0; 256]; MAX_ITEMS];
    let mut log_values = log_bytes.each_mut().map(|v| CallerMmsWriteBuffer::new(v));
    let mut log_results = [WriteResult::Success; MAX_ITEMS];
    let mut logs = CallerMmsLcbGroupService {
        endpoints: &mut log_endpoints,
        workspace: CallerMmsLcbGroupWorkspace {
            targets: &mut log_targets,
            values: &mut log_values,
            candidates: &mut log_candidates,
            results: &mut log_results,
        },
    };
    let mut sp = Permit;
    let mut setting_owners = [None; MAX_ITEMS];
    let mut setting_targets = [CallerSettingTarget::Unknown; MAX_ITEMS];
    let mut setting_read_bytes = [[0; 256]; MAX_ITEMS];
    let mut setting_reads = setting_read_bytes
        .each_mut()
        .map(|v| CallerMmsWriteBuffer::new(v));
    let mut setting_candidate_bytes = [[0; 256]; MAX_ITEMS];
    let mut setting_candidates = setting_candidate_bytes
        .each_mut()
        .map(|v| CallerMmsWriteBuffer::new(v));
    let mut setting_results = [WriteResult::Success; MAX_ITEMS];
    let mut setting_dispatch = CallerSettingGroupDispatch {
        context: CallerSettingServiceContext {
            association,
            now,
            activation_utc: [0, 0, 0, 0, 0, 0, 0, 0x60],
        },
        policy: &mut sp,
        workspace: CallerSettingGroupWorkspace {
            owners: &mut setting_owners,
            service: CallerSettingServiceWorkspace {
                targets: &mut setting_targets,
                reads: &mut setting_reads,
                candidates: &mut setting_candidates,
                results: &mut setting_results,
            },
        },
        limits: CallerSettingServiceLimits {
            metadata: true,
            ..Default::default()
        },
        failures: CallerSettingFailureProfile {
            denied: 3,
            invalid: 7,
            unavailable: 10,
            application: 9,
        },
    };
    let mut cp = control::LabControlPolicy;
    let mut value = [0; 256];
    let mut control_dispatch = ControlDispatch {
        association,
        now,
        max_response_bytes: typed_limits.max_pdu_size,
        policy: &mut cp,
        handler: output,
        value: &mut value,
        candidates: &mut [],
    };
    let mut read_bytes = [[0; 256]; MAX_ITEMS];
    let mut reads = read_bytes.each_mut().map(|v| CallerMmsWriteBuffer::new(v));
    let mut data_targets = [None; MAX_ITEMS];
    let mut data_logs = [None; MAX_ITEMS];
    let mut data_results = [WriteResult::Success; MAX_ITEMS];
    let mut workspace = CallerMmsProducerDataWorkspace {
        data: CallerMmsRcbDataWorkspace {
            targets: &mut data_targets,
            reads: &mut reads,
            results: &mut data_results,
        },
        logs: &mut data_logs,
    };
    let mut singleton = [0; 1024];
    let mut directory = [0; model::PROCESS_COUNT];
    let mut failure = |_: CallerMmsRcbDataFailure<'_>| 3;
    let mut service = local.with_ied_discovery(
        &mut directory,
        Default::default(),
        &mut report_group,
        &mut logs,
        settings,
        &mut setting_dispatch,
        controls,
        &mut control_dispatch,
        &mut singleton,
        &mut workspace,
        &mut failure,
    );
    let mut jp = Permit;
    let mut handler = |request: BorrowedServerRequest<'_>, out: &mut [u8]| {
        if let BorrowedMmsRequest::ReadJournal { query, mut limits } = request.value {
            limits.max_pdu_size = limits.max_pdu_size.min(typed_limits.max_pdu_size);
            // Explicit device interoperability profile; do not infer response encoding
            // from a request that contains no journal-variable values.
            limits.encoding = JournalVariableEncoding::ContextTagged;
            return journal
                .encode_read_response_authorized_into(
                    request.invoke_id,
                    query,
                    time_key,
                    limits,
                    &mut jp,
                    out,
                )
                .map_err(|e| {
                    CallerMmsIedDirectoryError::Directory(CallerMmsDirectoryDataServiceError::Data(
                        CallerMmsDataServiceError::Journal(e),
                    ))
                });
        }
        match service.handle_service(request, out) {
            Err(
                error @ CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Rcb(
                    CallerMmsRcbServiceError::History(_)
                    | CallerMmsRcbServiceError::Runtime(_)
                    | CallerMmsRcbServiceError::Quiescence,
                )),
            ) => {
                if let BorrowedMmsRequest::Write(write) = request.value
                    && write.values.len() <= MAX_ITEMS
                {
                    let code = if matches!(
                        error,
                        CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Rcb(
                            CallerMmsRcbServiceError::History(CallerBrcbHistoryError::EntryId)
                        ))
                    ) {
                        11
                    } else {
                        3
                    };
                    return encode_write_response_into(
                        request.invoke_id,
                        &[WriteResult::Failure(code); MAX_ITEMS][..write.values.len()],
                        out,
                    )
                    .map_err(|_| error);
                }
                Err(error)
            }
            Err(
                error @ (CallerMmsIedDirectoryError::Directory(
                    CallerMmsDirectoryDataServiceError::Data(CallerMmsDataServiceError::Model(
                        CallerMmsModelError::ReadOnly(_) | CallerMmsModelError::AccessDenied { .. },
                    )),
                )
                | CallerMmsIedDirectoryError::Ied(CallerMmsRcbDataError::Model(
                    CallerMmsModelError::ReadOnly(_) | CallerMmsModelError::AccessDenied { .. },
                ))),
            ) => {
                if let BorrowedMmsRequest::Write(write) = request.value
                    && write.values.len() <= MAX_ITEMS
                {
                    return encode_write_response_into(
                        request.invoke_id,
                        &[WriteResult::Failure(3); MAX_ITEMS][..write.values.len()],
                        out,
                    )
                    .map_err(|_| error);
                }
                Err(error)
            }
            result => result,
        }
    };
    let mut information = CallerMmsInformationServices::new(
        &mut handler,
        openiec61850_mms::confirmed::IdentifyResponse {
            vendor_name: b"openiec61850",
            model_name: b"STM32F746 lab",
            revision: b"1",
        },
        openiec61850_mms::services::StatusResponse {
            logical: openiec61850_mms::services::LogicalStatus::LimitedServicesPermitted,
            physical: openiec61850_mms::services::PhysicalStatus::NeedsCommissioning,
            local_detail: None,
        },
        typed_limits,
    );
    let mut adapter = CallerMmsServiceAdapter::new(&mut information, typed_limits);
    let result = runner.dispatch_received_pdu::<CallerIpError, _>(reply, &mut adapter);
    result.is_ok() || runner.prepared_response().is_some()
}

/// Declared lab epoch: day zero, millisecond time of day; never a synchronized UTC claim.
pub fn time_key(time: &[u8]) -> Option<u64> {
    let bytes: [u8; 6] = time.try_into().ok()?;
    Some(
        u64::from(u16::from_be_bytes([bytes[4], bytes[5]])) * 86_400_000
            + u64::from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
    )
}
pub fn time(now: u64) -> [u8; 6] {
    let day = u16::try_from(now / 86_400_000)
        .expect("lab time exhausted")
        .to_be_bytes();
    let millis = u32::try_from(now % 86_400_000).unwrap().to_be_bytes();
    [millis[0], millis[1], millis[2], millis[3], day[0], day[1]]
}

fn stop_full_history(
    log: &mut CallerMmsInstalledLog<'_>,
    journal: &CallerJournalStore<'_, '_, '_>,
    now: u64,
) {
    if journal.len() >= HISTORY && log.control.enabled() {
        // Explicit lab retention policy: preserve all retained records and stop logging.
        let _ = log.control.configure(now, false, log.control.triggers());
    }
}

/// Atomic device input -> original model, report window and enabled journal.
#[allow(clippy::too_many_arguments)]
#[allow(
    dead_code,
    reason = "The host consumer uses the same update path without the optional BRCB capture"
)]
pub fn update_button(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    report: &mut CallerMmsReportRuntime<'_, '_, '_>,
    log: &mut CallerMmsInstalledLog<'_>,
    journal: &mut CallerJournalStore<'_, '_, '_>,
    state: bool,
    observed: &mut bool,
    now: u64,
) {
    update_button_staged(
        model, report, log, journal, state, observed, now, None, None,
    );
}
/// One real RP/BR pair shares version-qualified process/LCB staging. BR remains local
/// while disconnected; no parallel producer or synthetic association is installed.
#[cfg_attr(not(target_os = "none"), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub fn update_button_reports(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    reports: &mut Reports<'_, '_>,
    lists: &CallerNamedListRegistry<'_, '_>,
    identity: CallerNamedListIdentity,
    log: &mut CallerMmsInstalledLog<'_>,
    journal: &mut CallerJournalStore<'_, '_, '_>,
    state: bool,
    observed: &mut bool,
    now: u64,
) {
    let dataset = lists
        .bind(identity, 0)
        .expect("fixed SCL report definition");
    let sources = [(dataset, reports[0].binding), (dataset, reports[1].binding)];
    let (urcb, brcb) = reports.split_at_mut(1);
    update_button_staged(
        model,
        &mut urcb[0].runtime,
        log,
        journal,
        state,
        observed,
        now,
        Some(&mut brcb[0].runtime),
        Some(&sources),
    );
}
#[allow(clippy::too_many_arguments)]
fn update_button_staged<'s, 'n, 'm>(
    model: &mut CallerMmsModel<'_, '_, '_, '_>,
    report: &mut CallerMmsReportRuntime<'s, 'n, 'm>,
    log: &mut CallerMmsInstalledLog<'_>,
    journal: &mut CallerJournalStore<'_, '_, '_>,
    state: bool,
    observed: &mut bool,
    now: u64,
    capture: Option<&mut CallerMmsReportRuntime<'s, 'n, 'm>>,
    sources: Option<&[(CallerMmsBoundDataSet<'_>, CallerMmsRcbBinding<'_>)]>,
) {
    if state == *observed {
        return;
    }
    stop_full_history(log, journal, now);
    let name = [ObjectName::DomainSpecific {
        domain_id: b"F746LD",
        item_id: b"GGIO1$ST$Ind$stVal",
    }];
    let values = [BorrowedData::Boolean(state)];
    let mut candidate_bytes = [0; 32];
    let mut candidates = [CallerMmsWriteBuffer::new(&mut candidate_bytes)];
    let Ok(prepared) = model.prepare_process_update(
        BorrowedVariables::from_names(&name),
        openiec61850_mms::data::BorrowedDataValues::from_slice(&values),
        Default::default(),
        &mut candidates,
    ) else {
        return;
    };
    let mapping = CallerMmsReportMemberMapping {
        index: 0,
        source: 0,
        selection: None,
        reference: Some(model::REPORT_SEEDS[0].references[0]),
        reason: None,
    };
    let binding = [CallerMmsEventBinding {
        member: mapping,
        declaration: openiec61850_mms::caller_ied::rcb::TriggerOptions::from_wire(0x40).unwrap(),
        updated: true,
    }];
    let (mut previous, mut final_value, mut report_bytes) = ([0; 32], [0; 32], [0; 32]);
    let mut report_values = [CallerMmsWriteBuffer::new(&mut report_bytes)];
    let mut members = [mapping];
    let target = CallerMmsReportEventTarget::new(
        report,
        CallerMmsReportEventStaging {
            bindings: &binding,
            members: &mut members,
            previous: &mut previous,
            candidate: &mut final_value,
            values: &mut report_values,
            projection: Default::default(),
        },
    );
    let (mut log_previous, mut log_final, mut log_bytes) = ([0; 32], [0; 32], [0; 32]);
    let mut log_values = [CallerMmsWriteBuffer::new(&mut log_bytes)];
    let mut log_members = [mapping];
    let entry = log
        .control
        .entries()
        .checked_add(1)
        .expect("lab log identity exhausted")
        .to_be_bytes();
    let time = time(now);
    let record = CallerMmsJournalRecord {
        entry_id: &entry,
        time: &time,
        time_key: now,
        tags: &[b"Ind"],
    };
    let log_target = CallerMmsLogEventTarget {
        control: &mut log.control,
        journal,
        record: Some(record),
        staging: CallerMmsReportEventStaging {
            bindings: &binding,
            members: &mut log_members,
            previous: &mut log_previous,
            candidate: &mut log_final,
            values: &mut log_values,
            projection: Default::default(),
        },
    };
    let result = if let Some(capture) = capture {
        let (mut previous, mut candidate, mut bytes) = ([0; 32], [0; 32], [0; 32]);
        let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
        let mut members = [mapping];
        let second = CallerMmsReportEventTarget::new(
            capture,
            CallerMmsReportEventStaging {
                bindings: &binding,
                members: &mut members,
                previous: &mut previous,
                candidate: &mut candidate,
                values: &mut values,
                projection: Default::default(),
            },
        );
        if let Some(sources) = sources {
            prepared.stage_named_report_events_lcb(now, &mut [target, second], sources, log_target)
        } else {
            prepared.stage_report_events_lcb(now, &mut [target, second], log_target)
        }
    } else {
        prepared.stage_report_events_lcb(now, &mut [target], log_target)
    };
    if result.is_ok() {
        *observed = state;
    }
}

pub fn tick_log(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    log: &mut CallerMmsInstalledLog<'_>,
    journal: &mut CallerJournalStore<'_, '_, '_>,
    now: u64,
) {
    stop_full_history(log, journal, now);
    let member = [CallerMmsSnapshotMember {
        index: 0,
        variable: BorrowedVariableSpecification {
            name: ObjectName::DomainSpecific {
                domain_id: b"F746LD",
                item_id: b"GGIO1$ST$Ind$stVal",
            },
            alternate_access: None,
        },
        reference: None,
    }];
    let mut bytes = [0; 32];
    let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
    let entry = log
        .control
        .entries()
        .checked_add(1)
        .expect("lab log identity exhausted")
        .to_be_bytes();
    let time = time(now);
    let _ = log.control.poll_snapshot(
        now,
        model,
        journal,
        CallerMmsLogSnapshot {
            members: &member,
            projection: Default::default(),
            values: &mut values,
            record: CallerMmsJournalRecord {
                entry_id: &entry,
                time: &time,
                time_key: now,
                tags: &[b"Ind"],
            },
        },
    );
}

/// Publish at most one due cause and try one retained local packet admission per turn.
pub fn tick_report(
    model: &CallerMmsModel<'_, '_, '_, '_>,
    report: &mut CallerMmsInstalledReport<'_, '_, '_, '_>,
    association: CallerMmsReportAssociation,
    outbox: &mut openiec61850_mms::caller_ied::report::CallerReportOutbox<'_, '_>,
    runner: &mut BorrowedMmsRunner<'_, '_>,
    now: u64,
) -> bool {
    use openiec61850_mms::caller_ied::report::CallerIedReportHeader;
    if outbox.front().is_some_and(|head| now >= head.deadline) {
        return false;
    }
    if report.runtime.owner() == Some(association) {
        let header = CallerIedReportHeader {
            report_id: report.binding.report_id,
            class: model::REPORT_SEEDS[0].class,
            options: report.binding.options.wire_bytes(),
            sequence: Some(0),
            timestamp: None,
            data_set: Some(report.binding.data_set),
            buffer_overflow: None,
            entry_id: None,
            configuration_revision: Some(report.binding.configuration_revision),
            subsequence: None,
            more_segments: false,
            member_count: 1,
        };
        let mut packet = [0; 1024];
        let mut packets = [CallerMmsWriteBuffer::new(&mut packet)];
        let mut inclusion = [0; 1];
        let mut lengths = [0];
        let deadline = now.checked_add(2000).expect("IED clock overflow");
        match report.runtime.prepare_next(association, now) {
            Ok(CallerMmsReportRuntimeWork::Buffered(turn)) => {
                let plans = [CallerMmsBufferedReportPlan {
                    header: turn.header(header),
                    first_member: 0,
                    end_member: 1,
                    not_before: now,
                    deadline,
                }];
                let _ = turn.publish(CallerMmsBufferedPublication {
                    outbox,
                    plans: &plans,
                    encoding: Default::default(),
                    packets: &mut packets,
                    inclusion: &mut inclusion,
                    lengths: &mut lengths,
                    now,
                });
            }
            Ok(CallerMmsReportRuntimeWork::Snapshot(turn)) => {
                let members = [CallerMmsSnapshotMember {
                    index: 0,
                    variable: BorrowedVariableSpecification {
                        name: ObjectName::DomainSpecific {
                            domain_id: b"F746LD",
                            item_id: b"GGIO1$ST$Ind$stVal",
                        },
                        alternate_access: None,
                    },
                    reference: Some(model::REPORT_SEEDS[0].references[0]),
                }];
                let plans = [CallerMmsSnapshotReportPlan {
                    header: turn.header(header),
                    members: &members,
                    reason: turn.reason(),
                    not_before: now,
                    deadline,
                }];
                let mut bytes = [0; 32];
                let mut values = [CallerMmsWriteBuffer::new(&mut bytes)];
                let _ = turn.publish_snapshot_reports(
                    model,
                    CallerMmsSnapshotPublication {
                        outbox,
                        plans: &plans,
                        projection: Default::default(),
                        encoding: Default::default(),
                        values: &mut values,
                        packets: &mut packets,
                        inclusion: &mut inclusion,
                        lengths: &mut lengths,
                        now,
                    },
                );
            }
            _ => (),
        }
    }
    let _ = outbox.try_send(runner, now);
    true
}
