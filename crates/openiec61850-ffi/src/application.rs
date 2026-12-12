//! Experimental owned application C API; additive ABI-1 extension, not frozen until P5 acceptance.
//! IEC 61850-8-1 Ed.2.1 / ISO 9506 Ed.2; PROVISIONAL.
//! Handles require exclusive external synchronization. Callbacks cannot reenter or unwind.
use crate::OPENIEC61850_STATUS_OPERATION_FAILED;
use crate::OpenIec61850Bytes;
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL, OPENIEC61850_STATUS_INVALID_ARGUMENT,
    OPENIEC61850_STATUS_INVALID_STATE, OPENIEC61850_STATUS_MALFORMED_INPUT, mem, ptr,
    ranges_overlap, slice, valid_byte_range,
};
use openiec61850_mms::{
    data::{Data, decode_data, encode_data},
    data_reference::{DataReference, FunctionalConstraint},
    ied::{IedClient, IedClientConfig},
    variable_access::{AccessResult, VariableSpecification, WriteResult},
};
use openiec61850_platform::{MonotonicClock, NeverCancel, OperationContext, SystemMonotonicClock};
use openiec61850_scl::{
    model::DocumentKind,
    version::{CompatibilityPolicy, SclEdition},
};
use openiec61850_server::{
    fixed_model::{FixedMmsModel, ReportEdition},
    scl_model::{SclBuildLimits, SclEngineeringBuildRequest, SclServerSelection},
};
use std::{net::SocketAddr, str::FromStr};
/// Remote access or service rejection. State-changing requests are never automatically replayed.
pub const OPENIEC61850_STATUS_REMOTE_ERROR: i32 = 7;
/// Immutable SCL construction input; all data is copied before returning.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ModelInput {
    /// Complete SCL XML, maximum 4 MiB.
    pub xml: OpenIec61850Bytes,
    /// Document extension: icd/cid/scd/iid/sed.
    pub kind: OpenIec61850Bytes,
    /// Exact edition: 1, 20, 21 or 22.
    pub edition: u32,
    /// Selected IED name.
    pub ied: OpenIec61850Bytes,
    /// Selected access point name.
    pub access_point: OpenIec61850Bytes,
}
/// Owns the complete live SCL model and a bounded last-result buffer. No I/O or workers.
pub struct OpenIec61850Model {
    pub(crate) origin: Option<crate::scl_engineering::EngineeringModelOrigin>,
    pub(super) model: FixedMmsModel,
    pub(crate) result: Vec<u8>,
}
/// Owns a selected transport/client, monotonic clock, pending operation and last-read buffer.
/// Destroy is abrupt disconnect. Call close first for negotiated orderly shutdown.
pub struct OpenIec61850IedClient {
    client: IedClient<transport::OwnedTransport>,
    clock: runtime::ApplicationClock,
    pending: Option<polling::Pending>,
    download: Option<openiec61850_mms::ied::files::DownloadContinuation<std::io::Error>>,
    upload: Option<openiec61850_mms::ied::files::UploadContinuation<std::io::Error>>,
    upload_recovery: Option<files::SavedUploadRecovery>,
    directory: Option<openiec61850_mms::ied::files::DirectoryContinuation<std::io::Error>>,
    directory_result: Option<Vec<openiec61850_mms::client::FileEntry>>,
    log_query: Option<log_polling::PendingLog>,
    log_recovery: Option<openiec61850_mms::ied::logs::LogQueryRecovery>,
    log_result: Option<logs::OpenIec61850Log>,
    discovery: Option<openiec61850_mms::ied::discovery::DiscoveryContinuation<std::io::Error>>,
    discovery_result: Option<discovery::OpenIec61850Discovery>,
    discovery_maximum: usize,
    brcb_snapshot: Option<openiec61850_mms::ied::brcb::BrcbSnapshotContinuation<std::io::Error>>,
    brcb_snapshot_result: Option<OpenIec61850ReportMonitor>,
    brcb_report_resynchronized: bool,
    brcb_lifecycle: Option<openiec61850_mms::ied::brcb::BrcbLifecycleContinuation<std::io::Error>>,
    brcb_session: Option<openiec61850_mms::ied::brcb::BrcbSession>,
    scl_report: Option<scl_inputs::PendingSclReport>,
    scl_urcb_session: Option<openiec61850_mms::ied::reports::UrcbSession>,
    scl_multicast: Option<multicast::PendingMulticast>,
    scl_multicast_result: Option<OpenIec61850SclMulticastAdmission>,
    scl_projection: Option<scl_inputs::PendingSclProjection>,
    scl_projection_result: Option<OpenIec61850SclValueProjection>,
    scl_projection_diagnostic: Option<openiec61850_mms::ied::scl_values::ProjectionDiagnostic>,
    data_set_result: Option<data_sets::OpenIec61850DataSetResult>,
    data_set_attributes: Option<data_set_attributes::OpenIec61850DataSetAttributes>,
    data_set_delete_result: Option<data_set_management::OpenIec61850DataSetDeleteResult>,
    data_set_directory: Option<data_set_directory::OpenIec61850DataSetDirectoryPage>,
    data_set_name_scan:
        Option<openiec61850_mms::ied::data_set_directory::DataSetNameScan<std::io::Error>>,
    result: Vec<u8>,
    report: Option<ReportRoute>,
    cancellation: std::sync::Arc<openiec61850_platform::CancellationToken>,
    failure: errors::ClientFailure,
    control_step: Option<openiec61850_mms::ied::control::ControlStepContinuation<std::io::Error>>,
    control_result: OpenIec61850ControlOutcome,
    control_result_ready: bool,
    control_open: Option<openiec61850_mms::ied::control::ControlOpenContinuation<std::io::Error>>,
    control: Option<openiec61850_mms::ied::control::ControlContinuation>,
}
pub(super) use crate::abi_support::boundary;
// SAFETY: exported caller contracts guarantee initialized live allocations; these helpers only
// validate representable extents/alignment and do not claim to validate arbitrary C addresses.
pub(super) unsafe fn bytes(value: OpenIec61850Bytes, maximum: usize) -> Result<Vec<u8>, i32> {
    if value.length > maximum || !valid_byte_range(value.data, value.length) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    if value.length == 0 {
        return Ok(Vec::new());
    }
    let mut copy = Vec::new();
    copy.try_reserve_exact(value.length)
        .map_err(|_| crate::OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
    copy.extend_from_slice(unsafe { slice::from_raw_parts(value.data, value.length) });
    Ok(copy)
}
pub(super) unsafe fn text(value: OpenIec61850Bytes, maximum: usize) -> Result<String, i32> {
    String::from_utf8(unsafe { bytes(value, maximum)? })
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
}
pub(super) unsafe fn handle<'a, T>(value: *mut T) -> Result<&'a mut T, i32> {
    if value.is_null() || !value.is_aligned() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(unsafe { &mut *value })
}
pub(super) unsafe fn output<T>(out: *mut *mut T, value: T) -> Result<(), i32> {
    if out.is_null() || !out.is_aligned() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    unsafe {
        out.write(Box::into_raw(Box::new(value)));
    }
    Ok(())
}
fn model_edition(selector: u32) -> Result<SclEdition, i32> {
    Ok(match selector {
        1 => SclEdition::Edition1,
        20 => SclEdition::Edition2_0,
        21 => SclEdition::Edition2_1,
        22 => SclEdition::Edition2_2,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    })
}

pub(super) unsafe fn build(input: OpenIec61850ModelInput) -> Result<FixedMmsModel, i32> {
    unsafe { build_with_report_edition(input, None) }
}
unsafe fn build_with_report_edition(
    input: OpenIec61850ModelInput,
    report_edition: Option<ReportEdition>,
) -> Result<FixedMmsModel, i32> {
    let xml = unsafe { bytes(input.xml, 4 * 1024 * 1024)? };
    let kind = DocumentKind::from_extension(&unsafe { text(input.kind, 4)? })
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
    let edition = model_edition(input.edition)?;
    let ied = unsafe { text(input.ied, 129)? };
    let ap = unsafe { text(input.access_point, 129)? };
    let limits = SclBuildLimits::default();
    let graph = openiec61850_scl::engineering::EngineeringDocument::parse(
        &xml,
        kind,
        CompatibilityPolicy::Exact(edition),
        limits.engineering,
    )
    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
    SclEngineeringBuildRequest {
        selection: SclServerSelection {
            ied_name: &ied,
            access_point_name: &ap,
        },
        vendor: b"openiec61850",
        model: b"C application",
        revision: env!("CARGO_PKG_VERSION").as_bytes(),
        limits,
    }
    .build_with_report_edition(&graph, report_edition)
    .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
}
pub(super) unsafe fn reference(
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
) -> Result<DataReference, i32> {
    let name = unsafe { text(name, 259)? };
    let fc = unsafe { text(fc, 2)? };
    DataReference::parse(
        &name,
        FunctionalConstraint::from_str(&fc).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
        129,
    )
    .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
}
unsafe fn copy_result<T>(
    owner: *mut T,
    data: &[u8],
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> Result<(), i32> {
    if required.is_null()
        || !required.is_aligned()
        || !valid_byte_range(buffer, capacity)
        || ranges_overlap(buffer, capacity, required.cast(), mem::size_of::<usize>())
        || ranges_overlap(owner.cast(), mem::size_of::<T>(), buffer, capacity)
        || ranges_overlap(
            owner.cast(),
            mem::size_of::<T>(),
            required.cast(),
            mem::size_of::<usize>(),
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    unsafe {
        required.write(data.len());
    }
    if capacity < data.len() {
        return Err(OPENIEC61850_STATUS_BUFFER_TOO_SMALL);
    }
    if !data.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(data.as_ptr(), buffer, data.len());
        }
    }
    Ok(())
}
fn deadline(clock: &dyn MonotonicClock, timeout_ms: u32) -> Result<u64, i32> {
    if timeout_ms == 0 || timeout_ms > 60000 {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    clock
        .now_ms()
        .checked_add(u64::from(timeout_ms))
        .ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)
}
/// Construct a model from an explicit SCL document and profile.
/// # Safety
/// Input spans must be readable; out must be aligned/writable and disjoint from every input.
/// On failure out is untouched. No pointers into input are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_create(
    input: OpenIec61850ModelInput,
    out: *mut *mut OpenIec61850Model,
) -> i32 {
    boundary(|| {
        let model = unsafe { build(input)? };
        unsafe {
            output(
                out,
                OpenIec61850Model {
                    origin: None,
                    model,
                    result: Vec::new(),
                },
            )
        }
    })
}
/// Destroy the model. Null is allowed.
/// # Safety
/// Pass one live uniquely owned handle exactly once; no concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_destroy(model: *mut OpenIec61850Model) {
    if !model.is_null() {
        drop(unsafe { Box::from_raw(model) });
    }
}
/// Read a live value into the owned last-result slot as complete MMS Data BER.
/// Use model_result to size/copy without re-executing this operation. Failure clears the slot.
/// # Safety
/// Live exclusive handle; readable spans disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_read(
    model: *mut OpenIec61850Model,
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        let reference = unsafe { reference(name, fc)? };
        let model = unsafe { handle(model)? };
        model.result.clear();
        let value = model.model.read_local(&VariableSpecification {
            name: reference.object_name(),
            alternate_access: None,
        });
        let AccessResult::Success(value) = value else {
            return Err(OPENIEC61850_STATUS_REMOTE_ERROR);
        };
        encode_data(&value, &mut model.result).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
    })
}
/// Atomically update a trusted process value using complete MMS Data BER.
/// This operation does not invoke physical control or activation callbacks.
/// # Safety
/// Live exclusive handle and readable spans disjoint from its allocation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_update(
    model: *mut OpenIec61850Model,
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
    value: OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        let reference = unsafe { reference(name, fc)? };
        let encoded = unsafe { bytes(value, 65000)? };
        let value = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let model = unsafe { handle(model)? };
        match model.model.update_local(
            &VariableSpecification {
                name: reference.object_name(),
                alternate_access: None,
            },
            &value,
        ) {
            Ok(WriteResult::Success) => Ok(()),
            _ => Err(OPENIEC61850_STATUS_REMOTE_ERROR),
        }
    })
}
/// Copy the retained model result, returning required length even if capacity is insufficient.
/// # Safety
/// Live handle, valid writable output/required extents, all mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_result(
    model: *mut OpenIec61850Model,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = unsafe { handle(model)? };
        unsafe { copy_result(model, &value.result, buffer, capacity, required) }
    })
}
/// Connect and associate to a numeric address (IPv4:port or \[IPv6\]:port), explicitly without TLS.
/// Timeout is 1..60000 milliseconds. No DNS, fallback, worker or automatic retry.
/// # Safety
/// Address readable; out writable/aligned and disjoint. On failure out is untouched.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_connect_unsecured(
    address: OpenIec61850Bytes,
    timeout_ms: u32,
    out: *mut *mut OpenIec61850IedClient,
) -> i32 {
    unsafe {
        openiec61850_ied_client_connect_unsecured_cancellable(address, timeout_ms, ptr::null(), out)
    }
}
/// Connect and associate with a shared cancellation token spanning TCP and protocol establishment.
/// Null token creates an uncancelled source; a supplied token remains installed after connection.
/// Caller must use a numeric address. No retry or fallback. Out is untouched on failure.
/// CANCELLED reports observed cancellation; RESOURCE_LIMIT reports TCP/association deadline.
/// Other transport/protocol failures report OPERATION_FAILED. TCP bootstrap polls the shared
/// nonblocking connector; no worker thread, DNS or blocking system connect is created.
/// # Safety
/// Same contracts as connect_unsecured; token is null or a live aligned handle.
/// Requests may run concurrently on the token; destruction must wait for this call to finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_connect_unsecured_cancellable(
    address: OpenIec61850Bytes,
    timeout_ms: u32,
    token: *const OpenIec61850Cancellation,
    out: *mut *mut OpenIec61850IedClient,
) -> i32 {
    boundary(|| {
        if out.is_null() || !out.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let address: SocketAddr = unsafe { text(address, 128)? }
            .parse()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let cancellation = unsafe { cancellation::shared(token)? };
        let clock = SystemMonotonicClock::new();
        let end = deadline(&clock, timeout_ms)?;
        let context = OperationContext::new(end, &clock, cancellation.as_ref());
        let socket = establishment::tcp(address, context)?;
        let stream = transport::OwnedTransport::new(socket);
        let mut client = IedClient::from_stream(stream, IedClientConfig::default(), context)
            .map_err(|error| establishment::protocol(error.into()))?;
        client
            .blocking()
            .associate(context)
            .map_err(establishment::protocol)?;
        unsafe {
            output(
                out,
                OpenIec61850IedClient {
                    client,
                    clock: clock.into(),
                    pending: None,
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
                    failure: ClientFailure::default(),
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
/// Read one IEC reference into the retained MMS Data BER result slot. Timeout never retries.
/// # Safety
/// Exclusive live handle; readable argument spans disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_read(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let reference = unsafe { reference(name, fc)? };
        let client = unsafe { handle(client)? };
        polling::require_idle(client)?;
        client.result.clear();
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let value = blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .read_value(&reference, context)
        .map_err(|error| client.failure.record(error))?;
        encode_data(&value.as_borrowed(), &mut client.result)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
    })
}
/// Write complete MMS Data BER to one IEC reference. Timeout means remote outcome may be unknown.
/// # Safety
/// Exclusive live handle; readable spans disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_write(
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
        polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .write_value(
            &reference,
            value,
            OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
        )
        .map_err(|error| client.failure.record(error))
    })
}
/// Copy retained read output without network I/O; a small buffer never reissues the Read.
/// # Safety
/// Exclusive live handle, writable output and required extents, all mutually disjoint.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_result(
    client: *mut OpenIec61850IedClient,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = unsafe { handle(client)? };
        unsafe { copy_result(client, &value.result, buffer, capacity, required) }
    })
}
/// Conclude/release/drain using one fixed timeout. A stop before submission leaves
/// the association intact. Destroy the handle when finished using it.
/// # Safety
/// Exclusive live client handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_close(
    client: *mut OpenIec61850IedClient,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .close(OperationContext::new(
            end,
            &client.clock,
            client.cancellation.as_ref(),
        ))
        .map_err(|error| client.failure.record(error))
    })
}
/// Destroy client and close transport abruptly if still open; null is allowed.
/// # Safety
/// Unique live handle, no concurrent calls, destroy exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_destroy(client: *mut OpenIec61850IedClient) {
    if !client.is_null() {
        drop(unsafe { Box::from_raw(client) });
    }
}
mod listener;
pub use listener::*;
mod static_process;
pub use static_process::*;
mod live_server;
pub use live_server::*;
mod scl_role;
pub use scl_role::*;
mod status;
pub use status::*;

mod l2;
pub use l2::*;

mod runtime;
pub use runtime::*;
mod polling;
pub use polling::*;

mod transport;
pub use transport::*;

/// Inline unsolicited report callback. Bytes contain the complete MMS InformationReport PDU and
/// are borrowed only for this call. Callback must neither block, reenter nor unwind.
pub type OpenIec61850ReportCallback =
    Option<unsafe extern "C" fn(*mut std::ffi::c_void, *const u8, usize)>;
#[derive(Clone, Copy)]
struct ReportRoute {
    callback: unsafe extern "C" fn(*mut std::ffi::c_void, *const u8, usize),
    context: *mut std::ffi::c_void,
}
impl ReportRoute {
    fn deliver(
        self,
        report: &openiec61850_mms::variable_access::information_report::OwnedInformationReport,
    ) {
        let encoded = report.encoded();
        unsafe {
            (self.callback)(self.context, encoded.as_ptr(), encoded.len());
        }
    }
}
fn blocking<'a>(
    client: &'a mut IedClient<transport::OwnedTransport>,
    report: Option<ReportRoute>,
    session: Option<&'a openiec61850_mms::ied::brcb::BrcbSession>,
) -> Result<openiec61850_mms::ied::blocking::BlockingIedClient<'a, transport::OwnedTransport>, i32>
{
    if client.has_suspended_control() {
        return Err(OPENIEC61850_STATUS_INVALID_STATE);
    }
    blocking_control(client, report, session)
}
fn blocking_control<'a>(
    client: &'a mut IedClient<transport::OwnedTransport>,
    report: Option<ReportRoute>,
    session: Option<&'a openiec61850_mms::ied::brcb::BrcbSession>,
) -> Result<openiec61850_mms::ied::blocking::BlockingIedClient<'a, transport::OwnedTransport>, i32>
{
    let mut capture = session
        .map(|session| session.report_handler(client))
        .transpose()
        .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)?;
    let mut adapter = client.blocking();
    if let Some(route) = report {
        adapter.on_report(openiec61850_mms::variable_access::information_report::InformationReportLimits::default(), move |report| {
            if let Some(capture) = capture.as_mut() { capture(&report); }
            route.deliver(&report);
        })
            .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)?;
    }
    Ok(adapter)
}
/// Install a required report sink before enabling an RCB. RCB attributes are configured through
/// explicit RCB APIs; this function does not reserve or enable a remote block.
/// # Safety
/// Exclusive live handle; context/function remain valid until replaced or client destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_reports(
    client: *mut OpenIec61850IedClient,
    callback: OpenIec61850ReportCallback,
    context: *mut std::ffi::c_void,
) -> i32 {
    boundary(|| {
        let callback = callback.ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        client.client.mms_mut().enable_information_reports(openiec61850_mms::variable_access::information_report::InformationReportLimits::default())
            .map_err(|_| OPENIEC61850_STATUS_INVALID_STATE)?;
        client.report = Some(ReportRoute { callback, context });
        Ok(())
    })
}
/// Poll at most one idle-client turn and forward an unsolicited report. No sleeping or worker.
/// Call between synchronous operations; the installed handler also receives interleaved reports.
/// # Safety
/// Exclusive live handle and live retained report callback/context.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_poll(client: *mut OpenIec61850IedClient) -> i32 {
    boundary(|| {
        let client = unsafe { handle(client)? };
        if client.control.is_some() || client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let route = client.report.ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        client.failure.clear();
        let now = client.clock.now_ms();
        let event = client
            .client
            .poll(
                OperationContext::new(u64::MAX, &client.clock, client.cancellation.as_ref()),
                now,
            )
            .map_err(|error| {
                client
                    .failure
                    .record(openiec61850_mms::ied::blocking::IedError::Client(error))
            })?;
        match event {
            openiec61850_mms::client::MmsClientEvent::InformationReport(report) => {
                client.observe_buffered_report(&report);
                route.deliver(&report);
            }
            openiec61850_mms::client::MmsClientEvent::Progress
            | openiec61850_mms::client::MmsClientEvent::WouldBlock => {}
            _ => return Err(OPENIEC61850_STATUS_INVALID_STATE),
        }
        Ok(())
    })
}

mod files;
pub use files::*;
mod file_store;
pub use file_store::*;
mod directory;
pub use directory::*;

mod publisher;
pub use publisher::*;

mod cancellation;
pub(crate) use cancellation::shared as shared_cancellation;
pub use cancellation::*;
mod operations;
pub use operations::*;

mod errors;
pub use errors::*;
mod logs;
pub use logs::*;

mod settings;
pub use settings::*;

mod control_session;
pub use control_session::*;

mod typed_reports;
pub use typed_reports::*;

mod rcb;
pub use rcb::*;
mod multicast;
pub use multicast::*;
mod scl_inputs;
pub use scl_inputs::*;

mod log_polling;
pub use log_polling::*;

mod discovery;
pub use discovery::*;

mod brcb_lifecycle;
pub use brcb_lifecycle::*;

mod control_polling;
pub use control_polling::*;

mod brcb_snapshot;
pub use brcb_snapshot::*;

mod data_sets;
pub use data_sets::*;

mod data_set_attributes;
pub use data_set_attributes::*;

mod data_set_management;
pub use data_set_management::*;

mod data_set_directory;
pub use data_set_directory::*;

mod establishment;
