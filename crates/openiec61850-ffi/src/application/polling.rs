//! One-step C IED operations. No blocking adapter, sleep or hidden retry.
use super::{
    IedClient, IedClientConfig, MonotonicClock, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT,
    OPENIEC61850_STATUS_OPERATION_FAILED, OpenIec61850Bytes, OpenIec61850Cancellation,
    OpenIec61850Clock, OpenIec61850ControlOutcome, OpenIec61850IedClient, OpenIec61850Transport,
    OperationContext, WriteResult, boundary, bytes, cancellation, deadline, decode_data,
    encode_data, errors, handle, mem, output, ranges_overlap, reference, runtime, transport,
};
use openiec61850_mms::{
    client::{MmsClientEvent, MmsClientState, ServiceResult},
    ied::{
        blocking::IedError,
        brcb::{BrcbAttribute, BrcbValue},
        files::{DirectoryEvent, DownloadEvent, UploadEvent},
        settings::SettingGroupStatus,
    },
    runner::{OwnedData, ReadResult},
};
use std::io;

/// One bounded client turn. kind: 0=idle,1=progress,2=operation complete,3=report.
/// A completion is emitted exactly once, including timeout/cancellation/remote rejection.
/// poll_event returns OK for a delivered completion; inspect status for operation success.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ClientEvent {
    /// Turn kind, as documented above.
    pub kind: u32,
    /// 0=none,1=association,2=Read,3=Write,4=close,5=download,6=upload,7=delete,8=rename,9=directory,10=journal,11=discovery,12=BRCB setup,13=BRCB release,14=control open,15=control step,16=BRCB GI snapshot,17=next BRCB report,18=DataSet Read,19=DataSet Write,20=DataSet attributes,21=DataSet create,22=DataSet delete,23=DataSet directory page,24=DataSet full name scan,25=SCL report setup,26=SCL report release,27=SCL schema projection,28=SCL report-binding/schema projection,29=SCL multicast source/schema admission.
    pub operation: u32,
    /// Request correlation ID; zero for association/close/idle.
    pub invoke_id: u32,
    /// Completion status using OPENIEC61850_STATUS constants; zero otherwise.
    pub status: i32,
}
#[derive(Clone, Copy)]
enum ReadProfile {
    Value,
    Brcb(BrcbAttribute),
    SettingGroup(bool),
}
#[derive(Clone, Copy)]
pub(super) struct Pending {
    operation: u32,
    invoke_id: u32,
    pub(super) deadline: u64,
    read_profile: ReadProfile,
}
pub(super) fn require_idle(client: &OpenIec61850IedClient) -> Result<(), i32> {
    if client.pending.is_some()
        || client.download.is_some()
        || client.upload.is_some()
        || client.directory.is_some()
        || client.data_set_name_scan.is_some()
        || client.log_query.is_some()
        || client.discovery.is_some()
        || client.brcb_snapshot.is_some()
        || client.brcb_lifecycle.is_some()
        || client.scl_report.is_some()
        || client.scl_projection.is_some()
        || client.scl_multicast.is_some()
        || client.control_step.is_some()
        || client.control_open.is_some()
        || client.control.is_some()
        || client.client.has_suspended_control()
        || client.client.state() != MmsClientState::Ready
    {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    }
    Ok(())
}
pub(super) fn checkpoint(client: &OpenIec61850IedClient, end: u64) -> Result<(), i32> {
    OperationContext::new(end, &client.clock, client.cancellation.as_ref())
        .checkpoint()
        .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)
}

/// Start association on a connected callback transport without polling or waiting.
/// Use poll_event until operation=1 completes. No socket/TLS handshake is started.
/// Clock/context stay borrowed; transport ownership is consumed after all argument validation,
/// including timeout/token validation. A valid but cancelled call consumes/destroys transport.
/// Timeout is 1..60000 ms. Association stops use CANCELLED/RESOURCE_LIMIT in the returned
/// status or operation=1 completion; established service operations retain their existing
/// status/detail contract. No std/heap-free guarantee is made for the full IED stack.
/// # Safety
/// Valid disjoint output, callback/context lifetimes as connect_transport_cancellable;
/// clock callback must remain live, monotonic, bounded, non-reentrant and non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_start_transport(
    transport: OpenIec61850Transport,
    clock: OpenIec61850Clock,
    timeout_ms: u32,
    token: *const OpenIec61850Cancellation,
    out: *mut *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || transport.receive.is_none()
            || transport.transmit.is_none()
            || transport.shutdown.is_none()
            || transport.destroy.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let clock = runtime::ApplicationClock::external(clock)?;
        let cancellation = unsafe { cancellation::shared(token)? };
        let end = deadline(&clock, timeout_ms)?;
        let stream = transport::OwnedTransport::new(transport::CallbackTransport(transport));
        let client = IedClient::from_stream(
            stream,
            IedClientConfig::default(),
            OperationContext::new(end, &clock, cancellation.as_ref()),
        )
        .map_err(|error| super::establishment::protocol(error.into()))?;
        // SAFETY: validated caller-owned output, all borrowed inputs copied into owned fields.
        unsafe {
            output(
                out,
                OpenIec61850IedClient {
                    client,
                    clock,
                    pending: Some(Pending {
                        operation: 1,
                        invoke_id: 0,
                        deadline: end,
                        read_profile: ReadProfile::Value,
                    }),
                    download: None,
                    upload: None,
                    upload_recovery: None,
                    directory: None,
                    directory_result: None,
                    log_query: None,
                    log_recovery: None,
                    log_result: None,
                    discovery: None,
                    discovery_result: None,
                    discovery_maximum: 0,
                    brcb_snapshot: None,
                    brcb_snapshot_result: None,
                    brcb_report_resynchronized: false,
                    brcb_lifecycle: None,
                    brcb_session: None,
                    scl_report: None,
                    scl_urcb_session: None,
                    scl_multicast: None,
                    scl_multicast_result: None,
                    scl_projection: None,
                    scl_projection_result: None,
                    scl_projection_diagnostic: None,
                    data_set_result: None,
                    data_set_attributes: None,
                    data_set_delete_result: None,
                    data_set_directory: None,
                    data_set_name_scan: None,
                    result: Vec::new(),
                    report: None,
                    cancellation,
                    failure: errors::ClientFailure::default(),
                    control_step: None,
                    control_result: OpenIec61850ControlOutcome::default(),
                    control_result_ready: false,
                    control_open: None,
                    control: None,
                },
            )
        }
    })
}
/// Queue one Read without I/O. Result is retained as MMS Data BER after successful completion.
/// Busy/invalid calls do not replace a pending operation. Inputs are copied before returning.
/// # Safety
/// Exclusive live handle; readable disjoint name/fc spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_read(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let reference = unsafe { reference(name, fc)? };
        let client = unsafe { handle(client)? };
        require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        checkpoint(client, end)?;
        let id = client
            .client
            .read_value(&reference, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        register(client, 2, id, end);
        Ok(())
    })
}
/// Queue one Write without I/O. A failed/expired Write may have reached the peer; never replay.
/// # Safety
/// Exclusive live handle and readable disjoint reference/fc/complete MMS Data BER spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_write(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
    value: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let reference = unsafe { reference(name, fc)? };
        let encoded = unsafe { bytes(value, 65000)? };
        let value = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let client = unsafe { handle(client)? };
        require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        checkpoint(client, end)?;
        let id = client
            .client
            .write_value(&reference, value, end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        register(client, 3, id, end);
        Ok(())
    })
}
/// Begin Conclude/release/drain without waiting; poll until operation=4 completes.
/// Destroy after successful close or terminal failure. A peer refusal remains Ready.
/// # Safety
/// Exclusive live client.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_close(
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        checkpoint(client, end)?;
        client
            .client
            .close(end)
            .map_err(|error| client.failure.record(IedError::Client(error)))?;
        register(client, 4, 0, end);
        Ok(())
    })
}
pub(super) fn register(
    client: &mut OpenIec61850IedClient,
    operation: u32,
    invoke_id: u32,
    deadline: u64,
) {
    client.pending = Some(Pending {
        operation,
        invoke_id,
        deadline,
        read_profile: ReadProfile::Value,
    });
    client.brcb_snapshot_result = None;
    client.control_result_ready = false;
    client.data_set_result = None;
    client.data_set_attributes = None;
    client.data_set_delete_result = None;
    client.data_set_directory = None;
    client.log_recovery = None;
    client.result.clear();
    client.directory_result = None;
    client.log_result = None;
    client.discovery_result = None;
    client.failure.clear();
}

pub(super) fn register_brcb_read(
    client: &mut OpenIec61850IedClient,
    invoke_id: u32,
    attribute: BrcbAttribute,
    deadline: u64,
) {
    register(client, 2, invoke_id, deadline);
    if let Some(pending) = client.pending.as_mut() {
        pending.read_profile = ReadProfile::Brcb(attribute);
    }
}
pub(super) fn register_setting_group_read(
    client: &mut OpenIec61850IedClient,
    invoke_id: u32,
    reservation: bool,
    deadline: u64,
) {
    register(client, 2, invoke_id, deadline);
    if let Some(pending) = client.pending.as_mut() {
        pending.read_profile = ReadProfile::SettingGroup(reservation);
    }
}

fn read_data(
    value: OwnedData,
    attribute: Option<BrcbAttribute>,
) -> Result<OwnedData, IedError<io::Error>> {
    match attribute {
        Some(attribute) => BrcbValue::from_data(attribute, value)
            .map(|value| value.to_data())
            .map_err(IedError::Invalid),
        None => Ok(value),
    }
}
fn read_result(
    mut results: Vec<ReadResult>,
    profile: ReadProfile,
) -> Result<OwnedData, IedError<io::Error>> {
    if let ReadProfile::SettingGroup(reservation) = profile {
        let status = SettingGroupStatus::from_results(results, reservation)?;
        return Ok(super::settings::status_data(status));
    }
    if results.len() != 1 {
        return Err(IedError::Invalid("unexpected Read result count"));
    }
    match results.remove(0) {
        ReadResult::Success(value) => read_data(
            value,
            match profile {
                ReadProfile::Brcb(attribute) => Some(attribute),
                _ => None,
            },
        ),
        ReadResult::Failure(code) => Err(IedError::Access(code)),
    }
}

impl OpenIec61850IedClient {
    fn poll_discovery(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::client::discovery::DiscoveryEvent;
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut query = self
            .discovery
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let outcome = query.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            self.clock.now_ms(),
        );
        let event = match outcome {
            Ok(DiscoveryEvent::Complete(entries)) => {
                let context = OperationContext::new(
                    pending.deadline,
                    &self.clock,
                    self.cancellation.as_ref(),
                );
                let snapshot = super::discovery::snapshot(entries, self.discovery_maximum, context);
                if let Err(stop) = context.checkpoint() {
                    self.client.disconnect();
                    return Ok(self.complete(
                        pending,
                        Err(IedError::Client(
                            openiec61850_mms::client::MmsClientError::Stopped(stop),
                        )),
                    ));
                }
                match snapshot {
                    Ok(log) => {
                        self.discovery_result = Some(log);
                        return Ok(self.complete(pending, Ok(())));
                    }
                    Err(status) => {
                        let mut event = self.complete(
                            pending,
                            Err(IedError::Invalid(
                                "discovery snapshot encoding/budget failed",
                            )),
                        );
                        event.status = status;
                        return Ok(event);
                    }
                }
            }
            Err(error) => return Ok(self.complete(pending, Err(IedError::Discovery(error)))),
            Ok(DiscoveryEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(DiscoveryEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(DiscoveryEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = query.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.discovery = Some(query);
        Ok(event)
    }
    fn poll_log(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::ied::logs::LogQueryEvent;
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut query = self
            .log_query
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let outcome = query.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            self.clock.now_ms(),
        );
        self.log_recovery = Some(query.recovery()?);
        let event = match outcome {
            Ok(LogQueryEvent::Complete(entries)) => {
                let context = OperationContext::new(
                    pending.deadline,
                    &self.clock,
                    self.cancellation.as_ref(),
                );
                let snapshot = super::logs::snapshot(entries, query.maximum, context);
                if let Err(stop) = context.checkpoint() {
                    self.client.disconnect();
                    return Ok(self.complete(
                        pending,
                        Err(IedError::Client(
                            openiec61850_mms::client::MmsClientError::Stopped(stop),
                        )),
                    ));
                }
                match snapshot {
                    Ok(log) => {
                        self.log_result = Some(log);
                        return Ok(self.complete(pending, Ok(())));
                    }
                    Err(status) => {
                        let mut event = self.complete(
                            pending,
                            Err(IedError::Invalid("log snapshot encoding/budget failed")),
                        );
                        event.status = status;
                        return Ok(event);
                    }
                }
            }
            Err(error) => {
                if query.recoverable {
                    self.log_query = Some(query);
                }
                return Ok(self.complete(pending, Err(error)));
            }
            Ok(LogQueryEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(LogQueryEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(LogQueryEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = query.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.log_query = Some(query);
        Ok(event)
    }
    fn poll_control_open(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::ied::control::ControlOpenEvent;
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut lifecycle = self
            .control_open
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let outcome = lifecycle.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            self.clock.now_ms(),
        );
        let event = match outcome {
            Ok(ControlOpenEvent::Complete(result)) => {
                self.control = Some(result);
                return Ok(self.complete(pending, Ok(())));
            }
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(ControlOpenEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(ControlOpenEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(ControlOpenEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = lifecycle.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.control_open = Some(lifecycle);
        Ok(event)
    }
    fn poll_brcb_lifecycle(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::ied::brcb::{BrcbLifecycleEvent, BrcbLifecycleResult};
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut lifecycle = self
            .brcb_lifecycle
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let outcome = lifecycle.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            self.clock.now_ms(),
        );
        let event = match outcome {
            Ok(BrcbLifecycleEvent::Complete(result)) => {
                match result {
                    BrcbLifecycleResult::Activated(session) => self.brcb_session = Some(session),
                    BrcbLifecycleResult::Released => self.brcb_session = None,
                }
                return Ok(self.complete(pending, Ok(())));
            }
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(BrcbLifecycleEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(BrcbLifecycleEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(BrcbLifecycleEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = lifecycle.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.brcb_lifecycle = Some(lifecycle);
        Ok(event)
    }
    fn poll_directory(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut directory = self
            .directory
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let now = self.clock.now_ms();
        let outcome = directory.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            now,
        );
        let event = match outcome {
            Ok(DirectoryEvent::Complete(entries)) => {
                self.directory_result = Some(entries);
                return Ok(self.complete(pending, Ok(())));
            }
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(DirectoryEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(DirectoryEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(DirectoryEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = directory.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.directory = Some(directory);
        Ok(event)
    }
    fn poll_data_set_name_scan(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::ied::data_set_directory::DataSetNameScanEvent;
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut directory = self
            .data_set_name_scan
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let now = self.clock.now_ms();
        let outcome = directory.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            now,
        );
        let event = match outcome {
            Ok(DataSetNameScanEvent::Complete(entries)) => {
                self.data_set_directory = Some(
                    super::data_set_directory::OpenIec61850DataSetDirectoryPage {
                        page: openiec61850_mms::runner::NameListPage {
                            identifiers: entries,
                            continue_after: None,
                        },
                    },
                );
                return Ok(self.complete(pending, Ok(())));
            }
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(DataSetNameScanEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(DataSetNameScanEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(DataSetNameScanEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = directory.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.data_set_name_scan = Some(directory);
        Ok(event)
    }
    fn operation_result(
        &mut self,
        p: Pending,
        event: MmsClientEvent,
    ) -> Result<(), IedError<io::Error>> {
        match event {
            MmsClientEvent::Associated if p.operation == 1 => Ok(()),
            MmsClientEvent::Read { invoke_id, results }
                if p.operation == 2 && invoke_id == p.invoke_id =>
            {
                self.retain_read_result(results, p.read_profile)
            }
            MmsClientEvent::Read { invoke_id, results }
                if p.operation == 18 && invoke_id == p.invoke_id =>
            {
                self.data_set_result = Some(
                    super::data_sets::OpenIec61850DataSetResult::from_read(results)?,
                );
                Ok(())
            }
            MmsClientEvent::Write { invoke_id, results }
                if p.operation == 19 && invoke_id == p.invoke_id =>
            {
                self.data_set_result = Some(
                    super::data_sets::OpenIec61850DataSetResult::from_write(results),
                );
                Ok(())
            }
            MmsClientEvent::Service {
                invoke_id,
                result: ServiceResult::DataSetAttributes(attributes),
            } if p.operation == 20 && invoke_id == p.invoke_id => {
                self.data_set_attributes = Some(
                    super::data_set_attributes::OpenIec61850DataSetAttributes::snapshot(
                        attributes.as_borrowed(),
                    ),
                );
                Ok(())
            }
            MmsClientEvent::Service {
                invoke_id,
                result: ServiceResult::DataSetDefined,
            } if p.operation == 21 && invoke_id == p.invoke_id => Ok(()),
            MmsClientEvent::Service {
                invoke_id,
                result: ServiceResult::DataSetsDeleted(result),
            } if p.operation == 22 && invoke_id == p.invoke_id => {
                self.data_set_delete_result = Some(
                    super::data_set_management::OpenIec61850DataSetDeleteResult {
                        matched: result.number_matched,
                        deleted: result.number_deleted,
                    },
                );
                Ok(())
            }
            MmsClientEvent::Service {
                invoke_id,
                result: ServiceResult::DataSetNames(page),
            } if p.operation == 23 && invoke_id == p.invoke_id => {
                self.data_set_directory =
                    Some(super::data_set_directory::OpenIec61850DataSetDirectoryPage { page });
                Ok(())
            }
            MmsClientEvent::UrcbRead {
                invoke_id, result, ..
            } if p.operation == 2 && invoke_id == p.invoke_id => match result {
                Ok(value) => encode_data(&value.to_data().as_borrowed(), &mut self.result)
                    .map_err(|_| IedError::Invalid("URCB result encoding failed")),
                Err(code) => Err(IedError::Access(code)),
            },
            MmsClientEvent::Write { invoke_id, results }
                if p.operation == 3 && invoke_id == p.invoke_id && results.len() == 1 =>
            {
                match results[0] {
                    WriteResult::Success => Ok(()),
                    WriteResult::Failure(code) => Err(IedError::Access(code)),
                }
            }
            MmsClientEvent::Negative { invoke_id, result }
                if matches!(p.operation, 2 | 3 | 7 | 8 | 18 | 19 | 20 | 21 | 22 | 23)
                    && invoke_id == p.invoke_id =>
            {
                Err(IedError::Negative(result))
            }
            MmsClientEvent::Service { invoke_id, result }
                if invoke_id == p.invoke_id
                    && matches!(
                        (p.operation, &result),
                        (7, ServiceResult::FileDeleted) | (8, ServiceResult::FileRenamed)
                    ) =>
            {
                Ok(())
            }
            MmsClientEvent::Closed if p.operation == 4 => Ok(()),
            MmsClientEvent::CloseRefused if p.operation == 4 => Err(IedError::CloseRefused),
            MmsClientEvent::ConcludeRefused(error) if p.operation == 4 => {
                Err(IedError::ConcludeRefused(error))
            }
            _ => {
                self.client.disconnect();
                Err(IedError::Invalid("unexpected completion"))
            }
        }
    }
    fn poll_upload(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut upload = self
            .upload
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let now = self.clock.now_ms();
        let outcome = upload.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            now,
        );
        if let Some(saved) = self.upload_recovery.as_mut() {
            saved.state = upload.recovery();
        }
        let event = match outcome {
            Ok(UploadEvent::Complete(_)) => return Ok(self.complete(pending, Ok(()))),
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(UploadEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(UploadEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(UploadEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = upload.abandon(&mut self.client);
                    if let Some(saved) = self.upload_recovery.as_mut() {
                        saved.state = upload.recovery();
                    }
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.upload = Some(upload);
        Ok(event)
    }
    fn poll_download(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut download = self
            .download
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let now = self.clock.now_ms();
        let outcome = download.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            now,
        );
        let event = match outcome {
            Ok(DownloadEvent::Complete(data)) => {
                self.result = data;
                return Ok(self.complete(pending, Ok(())));
            }
            Err(error) => {
                self.result.clear();
                return Ok(self.complete(pending, Err(error)));
            }
            Ok(DownloadEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(DownloadEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(DownloadEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = download.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.download = Some(download);
        Ok(event)
    }
    fn retain_read_result(
        &mut self,
        results: Vec<ReadResult>,
        profile: ReadProfile,
    ) -> Result<(), IedError<io::Error>> {
        let outcome = read_result(results, profile).and_then(|value| {
            encode_data(&value.as_borrowed(), &mut self.result)
                .map_err(|_| IedError::Invalid("result encoding failed"))
        });
        if matches!(outcome, Err(IedError::Invalid(_))) {
            self.result.clear();
            self.client.disconnect();
        }
        outcome
    }
    pub(super) fn complete(
        &mut self,
        pending: Pending,
        outcome: Result<(), IedError<io::Error>>,
    ) -> OpenIec61850ClientEvent {
        if pending.operation == 10
            && outcome.is_err()
            && let Some(saved) = self.log_recovery.as_mut()
        {
            saved.outcome = openiec61850_mms::ied::logs::LogQueryOutcome::Failed;
        }
        self.pending = None;
        let status = outcome.err().map_or(0, |error| {
            let status = self.failure.record(error);
            if pending.operation == 1 {
                self.failure.establishment_status()
            } else {
                status
            }
        });
        OpenIec61850ClientEvent {
            kind: 2,
            operation: pending.operation,
            invoke_id: pending.invoke_id,
            status,
        }
    }
    fn poll_operation(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        if self.scl_multicast.is_some() {
            return self.poll_scl_multicast();
        }
        if self.scl_projection.is_some() {
            return self.poll_scl_projection();
        }
        if self.scl_report.is_some() {
            return self.poll_scl_report();
        }
        if self.brcb_snapshot.is_some() {
            return self.poll_brcb_snapshot();
        }
        if self.control_step.is_some() {
            return self.poll_control_step();
        }
        if self.control_open.is_some() {
            return self.poll_control_open();
        }
        if self.brcb_lifecycle.is_some() {
            return self.poll_brcb_lifecycle();
        }
        if self.discovery.is_some() {
            return self.poll_discovery();
        }
        if self.log_query.is_some() {
            return self.poll_log();
        }
        if self.directory.is_some() {
            return self.poll_directory();
        }
        if self.data_set_name_scan.is_some() {
            return self.poll_data_set_name_scan();
        }
        if self.upload.is_some() {
            return self.poll_upload();
        }
        if self.download.is_some() {
            return self.poll_download();
        }
        if self.control.is_some() || self.client.has_suspended_control() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        if self.pending.is_none() && self.client.state() != MmsClientState::Ready {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let pending = self.pending;
        let end = pending.map_or(u64::MAX, |p| p.deadline);
        let now = self.clock.now_ms();
        let outcome = self.client.poll(
            OperationContext::new(end, &self.clock, self.cancellation.as_ref()),
            now,
        );
        let event = match outcome {
            Ok(event) => event,
            Err(error) => {
                let error = IedError::Client(error);
                return match pending {
                    Some(p) => Ok(self.complete(p, Err(error))),
                    None => Err(self.failure.record(error)),
                };
            }
        };
        match event {
            MmsClientEvent::WouldBlock => Ok(OpenIec61850ClientEvent::default()),
            MmsClientEvent::Progress => Ok(OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            }),
            MmsClientEvent::InformationReport(report) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                    Ok(OpenIec61850ClientEvent {
                        kind: 3,
                        ..Default::default()
                    })
                } else {
                    self.client.disconnect();
                    if let Some(p) = pending {
                        Ok(self.complete(p, Err(IedError::Invalid("missing report handler"))))
                    } else {
                        Err(OPENIEC61850_STATUS_INVALID_STATE)
                    }
                }
            }
            event => {
                let Some(p) = pending else {
                    self.client.disconnect();
                    return Err(OPENIEC61850_STATUS_INVALID_STATE);
                };
                let outcome = self.operation_result(p, event);
                Ok(self.complete(p, outcome))
            }
        }
    }
}
/// Advance one bounded turn and deliver at most one completion or report. Never sleeps.
/// Valid for both start_transport handles and idle synchronously connected handles.
/// Reports use the existing reports callback; set it while Ready before enabling reports.
/// While an async operation is pending, use only poll_event, cancellation, error/result
/// inspection or destroy. Other operations must not be mixed into the pending workflow.
/// A stopped clock (no advancement) cannot enforce a wall-clock timeout; the app owns scheduling.
/// Clock regression is terminal and reported as deadline failure. Results/errors are retained.
/// # Safety
/// Exclusive live handle, aligned writable event disjoint from the handle and retained buffers.
/// All transport/report/clock callbacks must return promptly and must not reenter.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_poll_event(
    client: *mut OpenIec61850IedClient,
    event: *mut OpenIec61850ClientEvent,
) -> i32 {
    boundary(|| {
        if event.is_null()
            || !event.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                event.cast(),
                mem::size_of::<OpenIec61850ClientEvent>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        let value = client.poll_operation()?;
        // SAFETY: output extent/alignment/disjointness are the validated caller contract.
        unsafe {
            event.write(value);
        }
        Ok(())
    })
}

impl OpenIec61850IedClient {
    pub(super) fn poll_control_step(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::ied::control::ControlStepEvent;
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut step = self
            .control_step
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let result = step.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            MonotonicClock::now_ms(&self.clock),
        );
        let event = match result {
            Ok(ControlStepEvent::Complete {
                session,
                termination,
            }) => {
                if let Some(value) = termination {
                    self.control_result = super::control_polling::outcome(value);
                } else if step.action() == openiec61850_mms::ied::control::ControlAction::Operate
                    && !session.pending()
                {
                    self.control_result.kind = 1;
                }
                self.control_result_ready = true;
                self.control = Some(session);
                let result = if self.control_result.kind == 3 {
                    Err(openiec61850_mms::ied::blocking::IedError::Access(
                        self.control_result.error,
                    ))
                } else {
                    Ok(())
                };
                return Ok(self.complete(pending, result));
            }
            Err(error) => {
                if let Some(value) = step.termination() {
                    self.control_result = super::control_polling::outcome(value);
                }
                self.control_result_ready = true;
                return Ok(self.complete(pending, Err(error)));
            }
            Ok(ControlStepEvent::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(ControlStepEvent::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(ControlStepEvent::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = step.abandon(&mut self.client);
                    return Ok(self.complete(
                        pending,
                        Err(openiec61850_mms::ied::blocking::IedError::Invalid(
                            "missing report handler",
                        )),
                    ));
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.control_step = Some(step);
        Ok(event)
    }
}

impl OpenIec61850IedClient {
    pub(super) fn observe_buffered_report(
        &self,
        report: &openiec61850_mms::variable_access::information_report::OwnedInformationReport,
    ) {
        if let Some(session) = &self.brcb_session {
            let _ = session.observe_report(&self.client, report);
        }
    }
    fn poll_brcb_snapshot(&mut self) -> Result<OpenIec61850ClientEvent, i32> {
        use openiec61850_mms::ied::brcb::BrcbSnapshotEvent as Event;
        let pending = self.pending.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let mut snapshot = self
            .brcb_snapshot
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let result = snapshot.poll(
            &mut self.client,
            OperationContext::new(pending.deadline, &self.clock, self.cancellation.as_ref()),
            self.clock.now_ms(),
        );
        let event = match result {
            Ok(Event::Complete { session, update }) => {
                self.brcb_report_resynchronized = update.resynchronized;
                if let Ok(report) = super::typed_reports::snapshot(update) {
                    self.brcb_snapshot_result = Some(report);
                    self.brcb_session = Some(session);
                    return Ok(self.complete(pending, Ok(())));
                }
                self.client.disconnect();
                return Ok(self.complete(
                    pending,
                    Err(IedError::Invalid("invalid snapshot publication")),
                ));
            }
            Err(error) => return Ok(self.complete(pending, Err(error))),
            Ok(Event::WouldBlock) => OpenIec61850ClientEvent::default(),
            Ok(Event::Progress) => OpenIec61850ClientEvent {
                kind: 1,
                ..Default::default()
            },
            Ok(Event::InformationReport(report)) => {
                if let Some(route) = self.report {
                    self.observe_buffered_report(&report);
                    route.deliver(&report);
                } else {
                    let _ = snapshot.abandon(&mut self.client);
                    return Ok(
                        self.complete(pending, Err(IedError::Invalid("missing report handler")))
                    );
                }
                OpenIec61850ClientEvent {
                    kind: 3,
                    ..Default::default()
                }
            }
        };
        self.brcb_snapshot = Some(snapshot);
        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn setting_group_reads_validate_multi_result_profile_and_access_failures() {
        let fields = vec![
            ReadResult::Success(OwnedData::Unsigned(2)),
            ReadResult::Success(OwnedData::Unsigned(1)),
            ReadResult::Success(OwnedData::Unsigned(0)),
            ReadResult::Success(OwnedData::Boolean(false)),
            ReadResult::Success(OwnedData::UtcTime(vec![0; 8])),
        ];
        let decoded = read_result(fields.clone(), ReadProfile::SettingGroup(false)).unwrap();
        let OwnedData::Structure(values) = decoded else {
            panic!("typed status structure")
        };
        assert_eq!(values.len(), 5);
        assert_eq!(values[0], OwnedData::Unsigned(2));
        assert!(read_result(fields.clone(), ReadProfile::Value).is_err());
        assert!(read_result(fields.clone(), ReadProfile::SettingGroup(true)).is_err());
        let mut denied = fields.clone();
        denied[1] = ReadResult::Failure(3);
        assert!(matches!(
            read_result(denied, ReadProfile::SettingGroup(false)),
            Err(IedError::Access(3))
        ));
        let mut malformed = fields;
        malformed[4] = ReadResult::Success(OwnedData::UtcTime(vec![0; 7]));
        assert!(read_result(malformed, ReadProfile::SettingGroup(false)).is_err());
    }
    #[test]
    fn buffered_reads_validate_before_result_encoding() {
        assert!(
            read_data(
                OwnedData::OctetString(vec![0; 7]),
                Some(BrcbAttribute::EntryId)
            )
            .is_err()
        );
        assert!(
            read_data(
                OwnedData::Unsigned(65536),
                Some(BrcbAttribute::SequenceNumber)
            )
            .is_err()
        );
        assert!(read_data(OwnedData::Unsigned(1), Some(BrcbAttribute::PurgeBuffer)).is_err());
        assert_eq!(
            read_data(
                OwnedData::OctetString(vec![1; 8]),
                Some(BrcbAttribute::EntryId)
            )
            .unwrap(),
            OwnedData::OctetString(vec![1; 8])
        );
        assert_eq!(
            read_data(OwnedData::Unsigned(65536), None).unwrap(),
            OwnedData::Unsigned(65536)
        );
    }
}
