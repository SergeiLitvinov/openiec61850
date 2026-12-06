//! Owned server C facade for host TCP or callback listeners, with explicit admission/authorization.
mod engineering;
use super::{
    DataReference, FixedMmsModel, FromStr, FunctionalConstraint, MonotonicClock, NeverCancel,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OPERATION_FAILED,
    OPENIEC61850_STATUS_REMOTE_ERROR, OpenIec61850Bytes, OpenIec61850MemoryFiles,
    OpenIec61850ModelInput, OperationContext, SocketAddr, SystemMonotonicClock, WriteResult,
    boundary, build, bytes, decode_data, handle, mem, output, ranges_overlap, reference, text,
};
use super::{
    OpenIec61850Clock, OpenIec61850Listener, listener::OwnedListener, runtime::ApplicationClock,
    transport::OwnedTransport,
};
pub use engineering::*;
use openiec61850_mms::connection::MmsAcceptError;
use openiec61850_mms::connection::MmsListener;
use openiec61850_mms::{
    BitString,
    runner::{MmsRunner, MmsRunnerError},
    server::ServerPolicy,
    stack::MmsStackConfig,
};
use openiec61850_platform::{AdmissionLimits, ByteStream, PeerMetadata, StdTcpListener};
use openiec61850_server::fixed_server::FixedMmsServer;
use openiec61850_server::fixed_server::ServerAuditKind;
use openiec61850_server::{
    IedServer,
    authorization::{
        AuthorizationDecision, AuthorizationDenyReason, AuthorizationPolicy, AuthorizationRequest,
        AuthorizedService,
    },
    fixed_server::{FixedServerApplication, FixedServerEvent, FixedServerLimits, ServerIdentity},
};
use openiec61850_server::{connection_set::ConnectionClosed, fixed_server::FixedServerClose};
use std::ffi::c_void;
/// Connection admission callback. Peer is a borrowed numeric address string, or empty for
/// callback transports without endpoint metadata. Return exactly 1 to admit; empty is not identity.
/// No credentials are inferred from a network address. The callback runs inline and cannot reenter.
pub type OpenIec61850AcceptCallback =
    Option<unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u8>;
/// Authorization callback: association ID, service 0=close,1=read,2=write,3=data-set,4=report,
/// 5=log,6=control,7=setting,8=file-read,9=file-write; borrowed object bytes. Return exactly 1 to permit.
pub type OpenIec61850AuthorizeCallback =
    Option<unsafe extern "C" fn(*mut c_void, u64, u32, *const u8, usize) -> u8>;
/// Retained callback policy; context and function pointers must outlive the server.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ServerCallbacks {
    /// Caller-owned opaque context, never freed by the library.
    pub context: *mut c_void,
    /// Required explicit unsecured connection admission.
    pub accept: OpenIec61850AcceptCallback,
    /// Required per-operation authorization. Missing callback denies everything.
    pub authorize: OpenIec61850AuthorizeCallback,
}
struct Application {
    callbacks: OpenIec61850ServerCallbacks,
    files: bool,
    audit: Option<AuditRoute>,
}
impl AuthorizationPolicy for Application {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        let service = match request.service {
            AuthorizedService::AssociationClose => 0,
            AuthorizedService::Read => 1,
            AuthorizedService::Write => 2,
            AuthorizedService::DataSetManage => 3,
            AuthorizedService::Report => 4,
            AuthorizedService::LogRead => 5,
            AuthorizedService::Control => 6,
            AuthorizedService::SettingGroup => 7,
            AuthorizedService::FileRead => 8,
            AuthorizedService::FileWrite => 9,
        };
        let allowed = self.callbacks.authorize.is_some_and(|callback| unsafe {
            callback(
                self.callbacks.context,
                request.subject.association.0,
                service,
                request.object_reference.as_ptr(),
                request.object_reference.len(),
            ) == 1
        });
        if allowed {
            AuthorizationDecision::Permit
        } else {
            AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny)
        }
    }
}
impl FixedServerApplication<OwnedTransport> for Application {
    fn security_event(&self, event: openiec61850_server::fixed_server::ServerAuditEvent) {
        if let Some(route) = self.audit {
            route.deliver(event);
        }
    }
    fn responder(
        &mut self,
        _peer: PeerMetadata,
    ) -> Result<MmsRunner, MmsRunnerError<std::io::Error>> {
        let mut stack = MmsStackConfig::default();
        stack.mms.max_pdu_size = 65000;
        let services = openiec61850_server::services::ServerServices::fixed_model(self.files);
        stack.responder(
            0x2222,
            ServerPolicy {
                max_confirmed_pdu_size: 65000,
                local_detail_called: Some(65000),
                max_outstanding_calling: 2,
                max_outstanding_called: 1,
                max_nesting_level: Some(32),
                version: 1,
                parameter_cbb: BitString {
                    // Keep the 11-bit ParameterCBB width even when trailing flags are clear.
                    unused_bits: 5,
                    bytes: &[0xf0, 0],
                },
                services_supported: services.bit_string(),
            },
        )
    }
    fn authenticate(&mut self, stream: &OwnedTransport) -> Option<ServerIdentity> {
        let peer = stream
            .peer_metadata()
            .remote_address
            .map(|address| address.to_string())
            .unwrap_or_default();
        self.callbacks
            .accept
            .filter(|callback| unsafe {
                callback(self.callbacks.context, peer.as_ptr(), peer.len()) == 1
            })
            .map(|_| ServerIdentity::anonymous())
    }
}
/// Owns a listener, SCL model, connections and retained policy. Calls are externally synchronized.
/// No worker starts; poll repeatedly. Destroy closes listener/connections; callbacks then cease.
pub struct OpenIec61850IedServer {
    pub(crate) origin: Option<crate::scl_engineering::EngineeringModelOrigin>,
    server: IedServer<OwnedListener, Application>,
    clock: ApplicationClock,
    polled: bool,
}
/// Build a live server from SCL and bind an explicitly unsecured numeric address.
/// Maximum clients 1..64; admission reserves 8 MiB per client. Context callbacks must be bounded.
/// # Safety
/// Valid readable input spans, required callbacks/context alive until destroy, writable disjoint out.
/// On failure out is untouched; no externally owned model is consumed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_create_unsecured(
    input: OpenIec61850ModelInput,
    address: OpenIec61850Bytes,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    out: *mut *mut OpenIec61850IedServer,
) -> i32 {
    unsafe { create_unsecured(input, address, maximum_clients, callbacks, out, None) }
}

/// Build the SCL-declared report controls with an explicit hosted wire schema.
/// The report edition and flags follow openiec61850_model_set_report_edition;
/// input.edition independently selects the SCL parser edition.
/// # Safety
/// Same span, callback lifetime and output requirements as openiec61850_ied_server_create_unsecured.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_create_unsecured_with_report_edition(
    input: OpenIec61850ModelInput,
    address: OpenIec61850Bytes,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    edition: u8,
    options: u8,
    out: *mut *mut OpenIec61850IedServer,
) -> i32 {
    unsafe {
        create_unsecured(
            input,
            address,
            maximum_clients,
            callbacks,
            out,
            Some((edition, options)),
        )
    }
}

unsafe fn create_unsecured(
    input: OpenIec61850ModelInput,
    address: OpenIec61850Bytes,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    out: *mut *mut OpenIec61850IedServer,
    edition: Option<(u8, u8)>,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || !(1..=64).contains(&maximum_clients)
            || callbacks.accept.is_none()
            || callbacks.authorize.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let address: SocketAddr = unsafe { text(address, 128)? }
            .parse()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let count =
            usize::try_from(maximum_clients).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let edition = edition
            .map(|(edition, flags)| super::static_process::reports::parse_edition(edition, flags))
            .transpose()?;
        let model = unsafe { super::build_with_report_edition(input, edition)? };
        let limits = FixedServerLimits {
            admission: AdmissionLimits {
                max_connections: count,
                max_handshakes: count,
                max_buffered_octets: count * 8 * 1024 * 1024,
            },
            buffered_octets_per_connection: 8 * 1024 * 1024,
            handshake_timeout_ms: 5000,
            association_timeout_ms: 3_600_000,
            close_timeout_ms: 5000,
        };
        let listener =
            StdTcpListener::bind(address).map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        let server = FixedMmsServer::new(
            MmsListener::new(OwnedListener::system(listener)),
            model,
            Application {
                callbacks,
                files: false,
                audit: None,
            },
            limits,
        )
        .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        unsafe {
            output(
                out,
                OpenIec61850IedServer {
                    origin: None,
                    server: IedServer::from_fixed(server),
                    clock: SystemMonotonicClock::new().into(),
                    polled: false,
                },
            )
        }
    })
}
/// Create a server on an application-owned nonblocking listener and monotonic clock.
/// No system listener, socket, worker or wait is created. SCL parsing/model storage still allocate.
/// Maximum clients 1..64; same protocol limits as create_unsecured. Creation performs no accept.
/// All arguments/model are validated before listener ownership transfers; out stays unchanged on error.
/// Each accepted transport transfers independently and is destroyed once on refusal/error/close.
/// Callback streams have no endpoint metadata: policy accept receives an empty peer string.
/// The policy remains explicitly anonymous; a TLS adapter does not automatically establish an IEC identity.
/// # Safety
/// Readable model spans; disjoint writable out; all policy/clock callbacks and contexts outlive
/// the server. Listener destroy owns only the listener, not contexts retained by accepted streams.
/// Every callback must be bounded, externally serialized, non-reentrant and non-unwinding.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_create_transport(
    input: OpenIec61850ModelInput,
    listener: OpenIec61850Listener,
    clock: OpenIec61850Clock,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    out: *mut *mut OpenIec61850IedServer,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || !(1..=64).contains(&maximum_clients)
            || callbacks.accept.is_none()
            || callbacks.authorize.is_none()
            || listener.accept.is_none()
            || listener.destroy.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let clock = ApplicationClock::external(clock)?;
        let count =
            usize::try_from(maximum_clients).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let model = unsafe { build(input)? };
        let limits = FixedServerLimits {
            admission: AdmissionLimits {
                max_connections: count,
                max_handshakes: count,
                max_buffered_octets: count * 8 * 1024 * 1024,
            },
            buffered_octets_per_connection: 8 * 1024 * 1024,
            handshake_timeout_ms: 5000,
            association_timeout_ms: 3_600_000,
            close_timeout_ms: 5000,
        };
        let server = FixedMmsServer::new(
            MmsListener::new(OwnedListener::external(listener)),
            model,
            Application {
                callbacks,
                files: false,
                audit: None,
            },
            limits,
        )
        .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        // SAFETY: validated aligned caller output, no retained input span.
        unsafe {
            output(
                out,
                OpenIec61850IedServer {
                    origin: None,
                    server: IedServer::from_fixed(server),
                    clock,
                    polled: false,
                },
            )
        }
    })
}
/// Create a polling IED server from static process rows and an application listener/clock.
/// No XML, socket, worker or accept is used during creation. Model buffers are copied.
/// Service configuration is not inferred; admission/authorization callbacks are required.
/// # Safety
/// Input row/field extents readable; out aligned/writable and disjoint from all input fields.
/// Listener and retained policy/clock contexts satisfy create_transport's ownership contract.
/// Invalid inputs leave out untouched and do not transfer or destroy the listener.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_create_static_transport(
    input: super::OpenIec61850StaticProcessInput,
    config: super::OpenIec61850StaticProcessConfig,
    listener: OpenIec61850Listener,
    clock: OpenIec61850Clock,
    maximum_clients: u32,
    callbacks: OpenIec61850ServerCallbacks,
    out: *mut *mut OpenIec61850IedServer,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || !(1..=64).contains(&maximum_clients)
            || callbacks.accept.is_none()
            || callbacks.authorize.is_none()
            || listener.accept.is_none()
            || listener.destroy.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let clock = ApplicationClock::external(clock)?;
        let count =
            usize::try_from(maximum_clients).map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        // SAFETY: builder validates all row/field extents and aliases before borrowing/copying.
        let model = unsafe {
            super::static_process::build_static(
                input,
                config,
                out.cast(),
                mem::size_of::<*mut OpenIec61850IedServer>(),
            )?
        };
        let limits = FixedServerLimits {
            admission: AdmissionLimits {
                max_connections: count,
                max_handshakes: count,
                max_buffered_octets: count * 8 * 1024 * 1024,
            },
            buffered_octets_per_connection: 8 * 1024 * 1024,
            handshake_timeout_ms: 5000,
            association_timeout_ms: 3_600_000,
            close_timeout_ms: 5000,
        };
        let server = FixedMmsServer::new(
            MmsListener::new(OwnedListener::external(listener)),
            model,
            Application {
                callbacks,
                files: false,
                audit: None,
            },
            limits,
        )
        .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        // SAFETY: validated aligned caller output, no retained input span.
        unsafe {
            output(
                out,
                OpenIec61850IedServer {
                    origin: None,
                    server: IedServer::from_fixed(server),
                    clock,
                    polled: false,
                },
            )
        }
    })
}
/// Run one nonblocking server turn. Event: 0=progress,1=accepted,2=associated,3=closed.
/// Detailed per-peer policy runs through callbacks. One peer closure does not fail the server.
/// # Safety
/// Live exclusive server; event is aligned writable and disjoint from the handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_poll(
    server: *mut OpenIec61850IedServer,
    event: *mut u32,
) -> i32 {
    boundary(|| {
        if event.is_null()
            || !event.is_aligned()
            || ranges_overlap(
                server.cast(),
                mem::size_of::<OpenIec61850IedServer>(),
                event.cast(),
                mem::size_of::<u32>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let server = unsafe { handle(server)? };
        server.polled = true;
        let now = server.clock.now_ms();
        let value = server
            .server
            .poll(
                OperationContext::new(u64::MAX, &server.clock, &NeverCancel),
                now,
            )
            .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        let code = match value {
            FixedServerEvent::Accepted(_) => 1,
            FixedServerEvent::Associated(_) => 2,
            FixedServerEvent::Closed { .. } => 3,
            _ => 0,
        };
        unsafe {
            event.write(code);
        }
        Ok(())
    })
}
/// Update a trusted process value between poll calls; live readers/reports observe committed state.
/// # Safety
/// Live exclusive handle and valid disjoint spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_update(
    server: *mut OpenIec61850IedServer,
    name: OpenIec61850Bytes,
    fc: OpenIec61850Bytes,
    value: OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        let reference = unsafe { reference(name, fc)? };
        let encoded = unsafe { bytes(value, 65000)? };
        let value = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let server = unsafe { handle(server)? };
        match server.server.update_value(&reference, &value) {
            Ok(WriteResult::Success) => Ok(()),
            _ => Err(OPENIEC61850_STATUS_REMOTE_ERROR),
        }
    })
}
/// Supply application UTC (exactly 8 octets) before timestamped reports/settings/logs.
/// # Safety
/// Live exclusive handle and valid readable disjoint time span.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_utc(
    server: *mut OpenIec61850IedServer,
    utc: OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        let utc: [u8; 8] = unsafe { bytes(utc, 8)? }
            .try_into()
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let server = unsafe { handle(server)? };
        server.server.model_mut().set_utc_time(utc);
        Ok(())
    })
}
/// Stop accepting clients and drain existing peers under a fixed grace interval (0..60000 ms).
/// Continue polling until connections close, then destroy. Repeating cannot extend a deadline.
/// # Safety
/// Live exclusive server handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_shutdown(
    server: *mut OpenIec61850IedServer,
    grace_ms: u32,
) -> i32 {
    boundary(|| {
        if grace_ms > 60000 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let server = unsafe { handle(server)? };
        server
            .server
            .begin_shutdown(server.clock.now_ms().saturating_add(u64::from(grace_ms)));
        Ok(())
    })
}
/// Destroy listener, all clients and model; callbacks/context remain caller-owned. Null is allowed.
/// # Safety
/// Unique live handle; no concurrent or reentrant calls; destroy exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_destroy(server: *mut OpenIec61850IedServer) {
    if !server.is_null() {
        drop(unsafe { Box::from_raw(server) });
    }
}

/// Transfer memory storage into a server before its first poll. File services become advertised;
/// access still requires explicit FileRead/FileWrite authorization. The empty builder stays valid.
/// # Safety
/// Two distinct live exclusive handles, no callbacks active. Contents consumed only on success.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_attach_files(
    server: *mut OpenIec61850IedServer,
    files: *mut OpenIec61850MemoryFiles,
) -> i32 {
    boundary(|| {
        if ranges_overlap(
            server.cast(),
            mem::size_of::<OpenIec61850IedServer>(),
            files.cast(),
            mem::size_of::<OpenIec61850MemoryFiles>(),
        ) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let files = unsafe { handle(files)? };
        let store = files
            .store
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let service = openiec61850_server::files::FileService::new(
            Box::new(store),
            openiec61850_server::files::FileServiceLimits::default(),
        )
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        server.server.model_mut().set_file_service(service);
        server.server.application_mut().files = true;
        Ok(())
    })
}

impl OpenIec61850IedServer {
    pub(super) fn model(&self) -> &FixedMmsModel {
        self.server.model()
    }
    pub(super) fn model_mut(&mut self) -> &mut FixedMmsModel {
        self.server.model_mut()
    }
}

/// Bounded non-secret security event. No credentials, object paths or process payloads are retained.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ServerAudit {
    /// Server-local monotonic milliseconds.
    pub monotonic_ms: u64,
    /// Stable local association ID when has_association=1.
    pub association: u64,
    /// Whether the event belongs to a retained connection.
    pub has_association: u8,
    /// 1=accepted,2=authenticated,3=authentication rejected,4=authorization,
    /// 5=resource limit,6=input/transport failure,7=deadline,8=closing,
    /// 9=conclude refused,10=closed,11=accept failure.
    pub kind: u32,
    /// Authorization service: same 0..9 mapping as policy callback; meaningful only for kind 4.
    pub service: u32,
    /// For authorization: 1=permit,2=default deny,3=explicit deny,4=insufficient authentication.
    pub decision: u32,
    /// For authenticated: 1 means TLS evidence was bound. Unsecured server emits zero.
    pub tls: u8,
}
/// Inline notification, borrowed for callback duration only; application owns retention/drop policy.
pub type OpenIec61850ServerAuditCallback =
    Option<unsafe extern "C" fn(*mut c_void, *const OpenIec61850ServerAudit)>;
#[derive(Clone, Copy)]
struct AuditRoute {
    callback: unsafe extern "C" fn(*mut c_void, *const OpenIec61850ServerAudit),
    context: *mut c_void,
}
impl AuditRoute {
    fn deliver(self, event: openiec61850_server::fixed_server::ServerAuditEvent) {
        let mut value = OpenIec61850ServerAudit {
            monotonic_ms: event.monotonic_ms,
            association: event.association.map_or(0, |id| id.0),
            has_association: u8::from(event.association.is_some()),
            ..Default::default()
        };
        value.kind = match event.kind {
            ServerAuditKind::Accepted => 1,
            ServerAuditKind::Authenticated { tls } => {
                value.tls = u8::from(tls);
                2
            }
            ServerAuditKind::AuthenticationRejected => 3,
            ServerAuditKind::Authorization { service, decision } => {
                value.service = match service {
                    AuthorizedService::AssociationClose => 0,
                    AuthorizedService::Read => 1,
                    AuthorizedService::Write => 2,
                    AuthorizedService::DataSetManage => 3,
                    AuthorizedService::Report => 4,
                    AuthorizedService::LogRead => 5,
                    AuthorizedService::Control => 6,
                    AuthorizedService::SettingGroup => 7,
                    AuthorizedService::FileRead => 8,
                    AuthorizedService::FileWrite => 9,
                };
                value.decision = match decision {
                    AuthorizationDecision::Permit => 1,
                    AuthorizationDecision::Deny(AuthorizationDenyReason::DefaultDeny) => 2,
                    AuthorizationDecision::Deny(AuthorizationDenyReason::ExplicitDeny) => 3,
                    AuthorizationDecision::Deny(
                        AuthorizationDenyReason::InsufficientAuthentication,
                    ) => 4,
                };
                4
            }
            ServerAuditKind::ResourceLimit => 5,
            ServerAuditKind::InputOrTransportFailure => 6,
            ServerAuditKind::DeadlineExpired => 7,
            ServerAuditKind::Closing => 8,
            ServerAuditKind::ConcludeRefused => 9,
            ServerAuditKind::Closed => 10,
            ServerAuditKind::AcceptFailure => 11,
        };
        unsafe {
            (self.callback)(self.context, &raw const value);
        }
    }
}
/// Install/replace an inline audit sink between poll calls; null disables it. No backlog/replay.
/// Events are notifications, not an authentication or authorization decision callback.
/// # Safety
/// Exclusive live server; callback/context live until replacement/destruction. Callback cannot
/// block, unwind, destroy or reenter the server. Copy any retained event before returning.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_audit(
    server: *mut OpenIec61850IedServer,
    callback: OpenIec61850ServerAuditCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        let server = unsafe { handle(server)? };
        server.server.application_mut().audit =
            callback.map(|callback| AuditRoute { callback, context });
        Ok(())
    })
}
/// Detailed result of one scheduling turn, with stable connection identity and close reason.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ServerEvent {
    /// 0=idle/progress,1=accepted,2=associated,3=closed,4=concluding,
    /// 5=conclude refused,6=releasing,7=accept failed.
    pub kind: u32,
    /// Present only for connection events (kinds 1..6).
    pub association: u64,
    /// 1 if association is valid.
    pub has_association: u8,
    /// Closed reason: 1=EOF/drained,2=peer deadline,3=shutdown deadline,4=input/transport,
    /// 5=association denied,6=peer abort,7=unexpected event,8=lifecycle failure.
    /// Accept failure: 20=listener transport,21=responder configuration,22=admission.
    pub reason: u32,
    /// 1 only when a peer release was requested; combine with reason, never assume success alone.
    pub release_requested: u8,
    /// For peer abort: source 0=user,1=provider.
    pub abort_source: i64,
    /// Whether an optional peer abort diagnostic was present.
    pub has_abort_diagnostic: u8,
    /// Decoded peer abort diagnostic.
    pub abort_diagnostic: i64,
}
/// Poll one turn and retain all lifecycle categories. Existing compact poll remains available.
/// Audit notifications are emitted inline through the registered sink from either poll function.
/// No application-side queue is allocated. Per-peer/accept failure remains a successful poll result.
/// # Safety
/// Exclusive live server, aligned writable event disjoint from the server and retained contexts.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_poll_event(
    server: *mut OpenIec61850IedServer,
    event: *mut OpenIec61850ServerEvent,
) -> i32 {
    boundary(|| {
        if event.is_null()
            || !event.is_aligned()
            || ranges_overlap(
                server.cast(),
                mem::size_of::<OpenIec61850IedServer>(),
                event.cast(),
                mem::size_of::<OpenIec61850ServerEvent>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let server = unsafe { handle(server)? };
        server.polled = true;
        let result = server
            .server
            .poll(
                OperationContext::new(u64::MAX, &server.clock, &NeverCancel),
                server.clock.now_ms(),
            )
            .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
        let mut value = OpenIec61850ServerEvent::default();
        let id = match result {
            FixedServerEvent::Idle => None,
            FixedServerEvent::Accepted(id) => {
                value.kind = 1;
                Some(id)
            }
            FixedServerEvent::Associated(id) => {
                value.kind = 2;
                Some(id)
            }
            FixedServerEvent::Concluding(id) => {
                value.kind = 4;
                Some(id)
            }
            FixedServerEvent::ConcludeRefused(id) => {
                value.kind = 5;
                Some(id)
            }
            FixedServerEvent::Releasing(id) => {
                value.kind = 6;
                Some(id)
            }
            FixedServerEvent::AcceptFailed(reason) => {
                value.kind = 7;
                value.reason = match reason {
                    MmsAcceptError::Transport(_) => 20,
                    MmsAcceptError::Configure(_) => 21,
                    MmsAcceptError::Admission(_) => 22,
                };
                None
            }
            FixedServerEvent::Closed {
                id,
                release_requested,
                reason,
            } => {
                value.kind = 3;
                value.release_requested = u8::from(release_requested);
                value.reason = match reason {
                    FixedServerClose::Connection(ConnectionClosed::EndOfStream) => 1,
                    FixedServerClose::Connection(ConnectionClosed::DeadlineElapsed) => 2,
                    FixedServerClose::Connection(ConnectionClosed::ShutdownDeadlineElapsed) => 3,
                    FixedServerClose::Connection(ConnectionClosed::Failed(_)) => 4,
                    FixedServerClose::AssociationDenied => 5,
                    FixedServerClose::PeerAbort { source, diagnostic } => {
                        value.abort_source = source as i64;
                        value.has_abort_diagnostic = u8::from(diagnostic.is_some());
                        value.abort_diagnostic = diagnostic.map_or(0, |reason| reason as i64);
                        6
                    }
                    FixedServerClose::UnexpectedEvent => 7,
                    FixedServerClose::Lifecycle(_) => 8,
                };
                Some(id)
            }
        };
        if let Some(id) = id {
            value.association = id.association_id().0;
            value.has_association = 1;
        }
        unsafe { event.write(value) };
        Ok(())
    })
}

/// Atomic application activation of a complete committed group. Values are ordered complete
/// MMS Data BER spans, borrowed only during the call. Return 0 only after successful activation;
/// nonzero u16 rejects activation. On rejection, application must preserve its previous state.
pub type OpenIec61850SettingActivationCallback =
    Option<unsafe extern "C" fn(*mut c_void, u16, *const OpenIec61850Bytes, usize) -> u16>;
pub(super) struct SettingActivationBridge {
    pub(super) callback:
        unsafe extern "C" fn(*mut c_void, u16, *const OpenIec61850Bytes, usize) -> u16,
    pub(super) context: *mut c_void,
}
// SAFETY: registration requires context/callback transferable between threads under exclusive
// server synchronization. No callback is invoked concurrently by this bridge.
unsafe impl Send for SettingActivationBridge {}
impl openiec61850_server::setting_group::SettingGroupHandler for SettingActivationBridge {
    type Error = u16;
    fn activate(&mut self, group: u16, values: &[Vec<u8>]) -> Result<(), u16> {
        let spans = values
            .iter()
            .map(|v| OpenIec61850Bytes {
                data: v.as_ptr(),
                length: v.len(),
            })
            .collect::<Vec<_>>();
        let result = unsafe { (self.callback)(self.context, group, spans.as_ptr(), spans.len()) };
        if result == 0 { Ok(()) } else { Err(result) }
    }
}
/// Replace the model-only SGCB activation policy before the first poll. Reference is LD/LN.SGCB.
/// Configuration failure preserves the previous handler. No implicit callback on installation.
/// # Safety
/// Exclusive live server; callback/context must outlive server or replacement, support transfer
/// between caller threads with external synchronization, and never unwind/reenter/block.
/// Callback must apply the entire group atomically or reject without changing physical state.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_setting_activation(
    server: *mut OpenIec61850IedServer,
    name: OpenIec61850Bytes,
    callback: OpenIec61850SettingActivationCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        let callback = callback.ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let name = unsafe { text(name, 259)? };
        openiec61850_mms::ied::settings::SettingGroupReference::parse(&name)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let reference = DataReference::parse(
            &name,
            FunctionalConstraint::from_str("SP")
                .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
            129,
        )
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        server
            .server
            .model_mut()
            .set_setting_group_handler(
                reference.domain().as_bytes(),
                reference.item().as_bytes(),
                Box::new(SettingActivationBridge { callback, context }),
            )
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
    })
}

/// Atomically add static data sets before the first server poll. Definitions are complete
/// MMS DefineNamedVariableList requests; process members and selections are validated.
/// Limits: 4096 definitions, 65536 bytes each, total budget 1..8 MiB including descriptors.
/// Failure preserves the registry. No callbacks or transport operations are invoked.
/// # Safety
/// Live exclusive server; aligned readable initialized descriptors and readable field
/// extents, disjoint from the opaque server allocation. No input references are retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_data_sets(
    server: *mut OpenIec61850IedServer,
    definitions: *const OpenIec61850Bytes,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let definitions = unsafe {
            super::static_process::data_set_definitions(
                server,
                definitions,
                count,
                max_input_octets,
            )?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::apply_data_sets(server.model_mut(), &definitions, max_input_octets)
    })
}

/// Atomically add static URCB/BRCB definitions before the first server poll.
/// Load process values and static data sets first. New engines start disabled/unowned;
/// existing controls and history survive any rejected batch. No input storage is retained.
/// Limits: 16 total controls, 1..8 MiB input budget including descriptors/nested fields.
/// # Safety
/// Live exclusive server; aligned readable rows and readable nested spans, disjoint from
/// the server allocation. Contexts/listener ownership and synchronization remain unchanged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_reports(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticReportControl,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::reports::definitions(server, rows, count, max_input_octets)?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::reports::apply(server.model_mut(), &rows, max_input_octets)
    })
}

/// Atomically load SGCB/groups before the first poll and before reports/logs.
/// Uses model_apply_static_settings limits and atomic rejection. No callbacks/I/O during
/// installation; bytes copied, contexts borrowed on success.
/// # Safety
/// Exclusive live server; readable aligned rows/activation entries and nested spans,
/// disjoint from its opaque allocation. Callback contexts must outlive server/replacement,
/// support synchronized thread transfer, never unwind/reenter/block, and reject activation
/// without changing application state. Null arrays allowed only for count zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_settings(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticSettingGroup,
    count: usize,
    activations: *const super::OpenIec61850SettingActivation,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let definitions = unsafe {
            super::static_process::settings::definitions(
                server,
                rows,
                count,
                activations,
                max_input_octets,
            )?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::settings::apply(server.model_mut(), definitions, max_input_octets)
    })
}

/// Atomically install fresh idle controls before the first poll. Uses the same limits,
/// copied configuration and explicit borrowed callbacks as model_apply_static_controls.
/// Installation performs no I/O or actuation. Rejection preserves existing handlers/state.
/// # Safety
/// Exclusive live server; readable aligned rows/actuation entries and nested spans,
/// disjoint from its opaque allocation. Callback contexts must outlive the server,
/// support synchronized thread transfer, never unwind/block/reenter or retain request spans.
/// Null arrays allowed for count zero.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_controls(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticControl,
    count: usize,
    actuations: *const super::OpenIec61850ControlActuation,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::controls::definitions(
                server,
                rows,
                count,
                actuations,
                max_input_octets,
            )?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::controls::apply(server.model_mut(), rows, max_input_octets)
    })
}

/// Publish a known physical outcome for a pending enhanced command, then continue polling
/// to deliver termination. Reference is domain/LN$CO$object. Owner/number must match.
/// Exactly success=1/cause=0 or success=0 with application additional cause.
/// # Safety
/// Exclusive live server; readable reference disjoint from its opaque allocation.
/// Call only after actuation callback returns, never reenter from a server callback.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_complete_control(
    server: *mut OpenIec61850IedServer,
    reference: OpenIec61850Bytes,
    association: u64,
    control_number: u8,
    success: u8,
    additional_cause: u16,
) -> i32 {
    boundary(|| {
        let (reference, termination) = unsafe {
            super::static_process::controls::completion(
                server,
                reference,
                success,
                additional_cause,
            )?
        };
        let server = unsafe { handle(server)? };
        super::static_process::controls::complete(
            server.model_mut(),
            reference,
            association,
            control_number,
            termination,
        )
    })
}

/// Atomically install absolute scalar thresholds before first poll and before reports/logs.
/// Limits/atomic rejection match model_apply_static_deadbands. No callbacks or I/O.
/// # Safety
/// Exclusive live server; readable aligned rows and nested spans disjoint from its opaque
/// allocation. Null rows permitted for zero count; no input storage is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_deadbands(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticDeadband,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::deadbands::definitions(server, rows, count, max_input_octets)?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::deadbands::apply(server.model_mut(), &rows, max_input_octets)
    })
}

/// Atomically copy trusted substitutions before first poll and before reports/logs.
/// Physical values and quality remain separate; no callbacks, events or I/O.
/// Limits/atomic rejection match openiec61850_model_apply_static_substitutions.
/// # Safety
/// Exclusive live server; readable initialized aligned rows and nested spans disjoint from
/// its opaque allocation. Null rows permitted for zero count; no input storage retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_substitutions(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticSubstitution,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::substitutions::definitions(
                server,
                rows,
                count,
                max_input_octets,
            )?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::substitutions::apply(server.model_mut(), &rows, max_input_octets)
    })
}

/// Atomically install empty application journals before first poll. Existing histories survive
/// rejection; limits match openiec61850_model_apply_static_journals. No callbacks/events or I/O.
/// # Safety
/// Exclusive live server; readable initialized aligned rows/nested fields disjoint from its
/// opaque allocation. Null rows allowed for zero count. No input retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_journals(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticJournal,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::journals::definitions(server, rows, count, max_input_octets)?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::journals::apply(server.model_mut(), &rows, max_input_octets)
    })
}

/// Atomically bind disabled LogControls before first poll; typed LG fields, static sets and
/// empty paired journals must exist. Limits match model_apply_static_log_controls; no I/O/events.
/// # Safety
/// Exclusive live server; readable initialized aligned rows/nested spans disjoint from its
/// opaque allocation. Null rows allowed for zero count. No input retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_log_controls(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticLogControl,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::log_controls::definitions(server, rows, count, max_input_octets)?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::log_controls::apply(server.model_mut(), &rows, max_input_octets)
    })
}

/// Install optional empty service tracking before first poll. Limits/atomic rejection match
/// model_apply_static_service_tracking; no callbacks, I/O or installation service records.
/// # Safety
/// Exclusive live server; readable initialized aligned rows disjoint from its opaque allocation.
/// Null rows allowed for zero count; no input retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_service_tracking(
    server: *mut OpenIec61850IedServer,
    rows: *const super::OpenIec61850StaticServiceTracking,
    count: usize,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let rows = unsafe {
            super::static_process::tracking::definitions(server, rows, count, max_input_octets)?
        };
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::tracking::apply(server.model_mut(), &rows, max_input_octets)
    })
}

/// Install explicit file quotas and transfer memory storage before first poll.
/// Failed configuration/replacement preserves the builder and existing file state.
/// # Safety
/// Distinct exclusive live server/store handles, no active callbacks or concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_file_service(
    server: *mut OpenIec61850IedServer,
    config: super::OpenIec61850StaticFileService,
    files: *mut OpenIec61850MemoryFiles,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        super::static_process::files::disjoint(server, files)?;
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let files = unsafe { handle(files)? };
        super::static_process::files::apply(server.model_mut(), files, config, max_input_octets)?;
        server.server.application_mut().files = true;
        Ok(())
    })
}

/// Initial branch policy: 0 disabled, 1 experimental ordered-Structure Read/Write.
/// Install before first poll/reports/logs; no callbacks, events, I/O or report rebinding.
/// # Safety
/// Exclusive live server; no active callbacks or concurrent/reentrant calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_branch_access_policy(
    server: *mut OpenIec61850IedServer,
    value: u8,
) -> i32 {
    boundary(|| {
        let policy = super::static_process::branch_policy::policy(value)?;
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        server
            .model_mut()
            .apply_static_branch_access_policy(policy)
            .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)
    })
}

/// Select the hosted URCB/BRCB schema before first poll and report installation.
/// Edition and option values match openiec61850_model_set_report_edition.
/// # Safety
/// Exclusive live server handle outside callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_report_edition(
    server: *mut OpenIec61850IedServer,
    edition: u8,
    options: u8,
) -> i32 {
    boundary(|| {
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::reports::set_edition(server.model_mut(), edition, options)
    })
}

/// Configure GetNameList item page size before the first server poll, 1..1024.
/// Default is 1024. This local item bound does not replace negotiated PDU byte limits.
/// Invalid configuration or an already-polled server preserves the previous setting.
/// # Safety
/// Exclusive live server handle; no callback/reentrant/concurrent access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_name_list_page_size(
    server: *mut OpenIec61850IedServer,
    maximum: usize,
) -> i32 {
    boundary(|| {
        if !(1..=1024).contains(&maximum) {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        server
            .model_mut()
            .set_name_list_page_size(maximum)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
    })
}

/// Set a nonzero GetNameList scan limit before the first server poll.
/// Counts visited model entries, including those filtered by scope or continuation.
/// Invalid configuration or an already-polled server preserves the previous setting.
/// # Safety
/// Exclusive live server handle; no callback/reentrant/concurrent access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_name_list_scan_entries(
    server: *mut OpenIec61850IedServer,
    maximum: usize,
) -> i32 {
    boundary(|| {
        if maximum == 0 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        server
            .model_mut()
            .set_name_list_scan_entries(maximum)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
    })
}

/// Configure an attached file service's Directory scan quota before the first poll.
/// Must exceed its page size and be at most 1048576. Default is 8192.
/// Missing service or already-polled server returns INVALID_STATE; invalid quota
/// returns INVALID_ARGUMENT. Failure preserves file state; no callbacks or storage I/O.
/// # Safety
/// Exclusive live server handle; no callback/reentrant/concurrent access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_file_directory_scan_entries(
    server: *mut OpenIec61850IedServer,
    maximum: usize,
) -> i32 {
    boundary(|| {
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::static_process::files::configure_directory_scan(server.model_mut(), maximum)
    })
}

/// Set the timeout in milliseconds for future ObtainFile transfers.
/// Storage must be attached and timeout_ms must be positive. Active deadlines are preserved.
/// # Safety
/// Exclusive live server handle, without active callbacks or concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_file_upload_timeout(
    server: *mut OpenIec61850IedServer,
    timeout_ms: u64,
) -> i32 {
    boundary(|| {
        let server = unsafe { handle(server)? };
        super::static_process::files::configure_upload_timeout(server.model_mut(), timeout_ms)
    })
}

/// Read the timeout for new ObtainFile transfers. Output is unchanged on error.
/// # Safety
/// Exclusive live server handle and a distinct writable uint64_t output, without active callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_get_file_upload_timeout(
    server: *mut OpenIec61850IedServer,
    out: *mut u64,
) -> i32 {
    boundary(|| {
        super::static_process::files::disjoint(server, out)?;
        let timeout = unsafe { handle(server)? }
            .model_mut()
            .file_upload_timeout_ms()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe { out.write(timeout) };
        Ok(())
    })
}

/// Install a complete file-service profile with explicit memory storage before first poll.
/// Failure preserves builder contents and existing file state; no storage I/O or callbacks.
/// # Safety
/// Distinct exclusive live server and store handles, no active callbacks or concurrent calls.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_apply_static_file_service_profile(
    server: *mut OpenIec61850IedServer,
    config: super::OpenIec61850StaticFileServiceProfile,
    files: *mut OpenIec61850MemoryFiles,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        super::static_process::files::disjoint(server, files)?;
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let files = unsafe { handle(files)? };
        super::static_process::files::apply_profile(
            server.model_mut(),
            files,
            config,
            max_input_octets,
        )?;
        server.server.application_mut().files = true;
        Ok(())
    })
}

/// Attach a caller storage driver with complete quotas before first poll.
/// Ownership transfers only on success; failed admission invokes no callbacks/destroy.
/// Existing file service and retained state are never replaced. No storage I/O on attach.
/// # Safety
/// Exclusive live server. Driver context must be transferable, bounded, nonreentrant,
/// and satisfy its atomic-storage contract; it must not alias the server handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_attach_file_store(
    server: *mut OpenIec61850IedServer,
    config: super::OpenIec61850StaticFileServiceProfile,
    driver: super::OpenIec61850FileStoreDriver,
    max_input_octets: usize,
) -> i32 {
    boundary(|| {
        let server = unsafe { handle(server)? };
        if server.polled {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        super::file_store::attach(server.model_mut(), config, driver, max_input_octets)?;
        server.server.application_mut().files = true;
        Ok(())
    })
}
