//! Socket-owning connection facade for the bounded fixed MMS server model.
//!
//! Standard baseline: ISO 9506-1/-2:2003, Edition 2, and IEC
//! 61850-8-1:2011+A1:2020 CSV, Edition 2.1. Verification: `PROVISIONAL`.

use crate::authorization::{AuthorizationPolicy, AuthorizationSubject};
use crate::fixed_model::{FixedMmsModel, FixedModelError};
use crate::report_control::AssociationId;
use alloc::borrow::ToOwned;
#[cfg(all(test, feature = "std"))]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt::{self, Display, Formatter};
use openiec61850_mms::connection::{MmsConnection, MmsConnectionError, MmsPumpStatus};
use openiec61850_mms::runner::{MmsDispatchError, MmsEvent, MmsRunnerError};
use openiec61850_mms::server::ConfirmedPduHandler;
use openiec61850_platform::{ByteStream, OperationContext};

/// Fixed server connection failure.
#[derive(Debug, Eq, PartialEq)]
pub enum FixedConnectionError<E> {
    /// A retained connection was supplied a different association owner.
    AssociationChanged,
    /// Socket, framing, or protocol runner failed.
    Connection(MmsConnectionError<E>),
    /// Tracked fixed-model service dispatch failed.
    Dispatch(MmsDispatchError<E, FixedModelError>),
}

impl<E: Display> Display for FixedConnectionError<E> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::AssociationChanged => formatter.write_str("connection association owner changed"),
            Self::Connection(error) => error.fmt(formatter),
            Self::Dispatch(error) => error.fmt(formatter),
        }
    }
}

impl<E: Error + 'static> Error for FixedConnectionError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::AssociationChanged => None,
            Self::Connection(error) => Some(error),
            Self::Dispatch(error) => Some(error),
        }
    }
}

/// Owns one MMS connection and its fixed stateful server model.
pub struct FixedMmsServerConnection<S> {
    connection: MmsConnection<S>,
    model: FixedMmsModel,
}

struct AuthorizedFixedHandler<'model, 'subject, P: ?Sized> {
    model: &'model mut FixedMmsModel,
    subject: AuthorizationSubject<'subject>,
    policy: &'model P,
}

impl<P: AuthorizationPolicy + ?Sized> ConfirmedPduHandler for AuthorizedFixedHandler<'_, '_, P> {
    type Error = FixedModelError;

    fn handle_pdu(&mut self, request: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.model
            .dispatch_authorized(request, self.subject, self.policy)
    }

    fn handle_pdu_with_response_limit(
        &mut self,
        request: &[u8],
        maximum: usize,
    ) -> Result<Vec<u8>, Self::Error> {
        self.model.dispatch_for_connection(
            request,
            self.subject.association,
            Some((self.subject, self.policy)),
            maximum,
        )
    }
}

struct AssociationFixedHandler<'a> {
    model: &'a mut FixedMmsModel,
    association: AssociationId,
}

impl ConfirmedPduHandler for AssociationFixedHandler<'_> {
    type Error = FixedModelError;

    fn handle_pdu(&mut self, request: &[u8]) -> Result<Vec<u8>, Self::Error> {
        self.model.dispatch_association(request, self.association)
    }

    fn handle_pdu_with_response_limit(
        &mut self,
        request: &[u8],
        maximum: usize,
    ) -> Result<Vec<u8>, Self::Error> {
        self.model
            .dispatch_for_connection::<crate::authorization::DenyAll>(
                request,
                self.association,
                None,
                maximum,
            )
    }
}

impl<S: ByteStream> FixedMmsServerConnection<S> {
    /// Combines an accepted connection and fixed model.
    #[must_use]
    pub const fn new(connection: MmsConnection<S>, model: FixedMmsModel) -> Self {
        Self { connection, model }
    }

    /// Performs one bounded connection pump and dispatches MMS service data without authorization.
    ///
    /// This compatibility path is intended for isolated or externally protected deployments.
    /// Use [`Self::pump_authorized`] when this layer owns the authorization boundary. Association
    /// and release events remain visible for admission, authentication, and shutdown policy.
    ///
    /// # Errors
    ///
    /// Returns connection or tracked fixed-model dispatch failures.
    pub fn pump(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>> {
        self.model
            .pump_connection(&mut self.connection, context, now)
    }

    /// Performs one bounded pump and authorizes every dispatched fixed-model MMS operation.
    ///
    /// The caller supplies the subject derived for this association. Authentication evidence is
    /// input to `policy`; it never grants access without an explicit permit decision.
    ///
    /// # Errors
    ///
    /// Returns connection or tracked fixed-model dispatch failures.
    pub fn pump_authorized<P: AuthorizationPolicy + ?Sized>(
        &mut self,
        context: OperationContext<'_>,
        now: u64,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>> {
        self.model
            .pump_connection_authorized(&mut self.connection, context, now, subject, policy)
    }

    /// Exposes the underlying connection for association/release decisions and orderly shutdown.
    pub fn connection_mut(&mut self) -> &mut MmsConnection<S> {
        &mut self.connection
    }

    /// Returns the connection and model for migration or teardown.
    #[must_use]
    pub fn into_parts(self) -> (MmsConnection<S>, FixedMmsModel) {
        (self.connection, self.model)
    }
}

impl FixedMmsModel {
    /// Pumps a connection with an explicit, stable data-set owner, without authorization.
    ///
    /// Use distinct owners for connections sharing this model and call `disconnect`
    /// when an owner terminates. Scheduling semantics match `pump_connection`.
    ///
    /// # Errors
    ///
    /// Returns transport, protocol or tracked dispatch failures.
    pub fn pump_connection_association<S: ByteStream>(
        &mut self,
        connection: &mut MmsConnection<S>,
        context: OperationContext<'_>,
        now: u64,
        association: AssociationId,
    ) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>> {
        pump_model(
            connection,
            context,
            now,
            &mut AssociationFixedHandler {
                model: self,
                association,
            },
        )
    }

    /// Pumps one caller-owned connection against this shared model, without authorization.
    ///
    /// An event loop can call this method for several connections in turn. Each
    /// connection retains its own protocol state, invoke IDs, queues and admission
    /// permit; only the model is shared. Exclusive borrowing serializes service
    /// dispatch without locks or a per-client model copy. Dropping a connection
    /// does not reset stored values.
    ///
    /// The caller owns connection-count/buffer admission limits, fair scheduling,
    /// deadlines, association/release decisions and connection removal. One call
    /// performs one bounded pump; it does not run a listener or auto-accept peers.
    /// This unsecured path is for isolated or externally protected deployments.
    /// Use [`Self::pump_connection_authorized`] for per-association authorization.
    /// This compatibility method uses data-set owner zero. For multiple connections,
    /// use `pump_connection_association` with distinct owners and explicit cleanup.
    ///
    /// # Errors
    ///
    /// Returns connection or tracked dispatch errors for this connection only.
    /// A successful model mutation is not rolled back if response queueing fails;
    /// do not automatically retry state-changing requests after transport failure.
    pub fn pump_connection<S: ByteStream>(
        &mut self,
        connection: &mut MmsConnection<S>,
        context: OperationContext<'_>,
        now: u64,
    ) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>> {
        pump_model(connection, context, now, self)
    }

    /// Pumps one connection against the shared model with its own subject and policy.
    ///
    /// Ownership, scheduling and failure semantics match [`Self::pump_connection`].
    /// The caller must supply the subject validated for this particular connection;
    /// neither identities nor permissions are cached in the shared model. Every
    /// dispatched service is checked anew, including each Read/Write item.
    ///
    /// # Errors
    ///
    /// Returns connection or tracked fixed-model dispatch failures.
    pub fn pump_connection_authorized<S: ByteStream, P: AuthorizationPolicy + ?Sized>(
        &mut self,
        connection: &mut MmsConnection<S>,
        context: OperationContext<'_>,
        now: u64,
        subject: AuthorizationSubject<'_>,
        policy: &P,
    ) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>> {
        let mut handler = AuthorizedFixedHandler {
            model: self,
            subject,
            policy,
        };
        pump_model(connection, context, now, &mut handler)
    }
}

trait StatefulHandler: ConfirmedPduHandler<Error = FixedModelError> {
    fn files(&mut self) -> Option<&mut crate::files::FileService>;
    fn owner(&self) -> AssociationId;
    fn set_time(&mut self, now: u64);
    fn report_queued(&mut self);
    fn report(&mut self, now: u64, maximum: usize) -> Result<Option<Vec<u8>>, FixedModelError>;
    fn file_write_permitted(&self, name: &str) -> bool;
    fn file_completed(&mut self, name: &str, response: Option<&[u8]>);
    fn file_budget_refused(&mut self, id: u32, name: &str);
}
impl StatefulHandler for FixedMmsModel {
    fn files(&mut self) -> Option<&mut crate::files::FileService> {
        self.files.as_mut()
    }
    fn owner(&self) -> AssociationId {
        AssociationId(0)
    }
    fn file_completed(&mut self, name: &str, response: Option<&[u8]>) {
        self.track_file_completion(AssociationId(0), name, response);
    }
    fn file_budget_refused(&mut self, id: u32, name: &str) {
        self.track_file_budget_refusal(AssociationId(0), id, name);
    }
    fn set_time(&mut self, now: u64) {
        self.set_time(now);
    }
    fn report_queued(&mut self) {
        FixedMmsModel::report_queued(self, AssociationId(0));
    }
    fn report(&mut self, now: u64, maximum: usize) -> Result<Option<Vec<u8>>, FixedModelError> {
        self.poll_report(AssociationId(0), now, maximum, |_, _| true)
    }
    fn file_write_permitted(&self, _: &str) -> bool {
        true
    }
}
impl StatefulHandler for AssociationFixedHandler<'_> {
    fn files(&mut self) -> Option<&mut crate::files::FileService> {
        self.model.files.as_mut()
    }
    fn owner(&self) -> AssociationId {
        self.association
    }
    fn file_completed(&mut self, name: &str, response: Option<&[u8]>) {
        self.model
            .track_file_completion(self.association, name, response);
    }
    fn file_budget_refused(&mut self, id: u32, name: &str) {
        self.model
            .track_file_budget_refusal(self.association, id, name);
    }
    fn set_time(&mut self, now: u64) {
        self.model.set_time(now);
    }
    fn report_queued(&mut self) {
        self.model.report_queued(self.association);
    }
    fn report(&mut self, now: u64, maximum: usize) -> Result<Option<Vec<u8>>, FixedModelError> {
        self.model
            .poll_report(self.association, now, maximum, |_, _| true)
    }
    fn file_write_permitted(&self, _: &str) -> bool {
        true
    }
}
impl<P: AuthorizationPolicy + ?Sized> StatefulHandler for AuthorizedFixedHandler<'_, '_, P> {
    fn files(&mut self) -> Option<&mut crate::files::FileService> {
        self.model.files.as_mut()
    }
    fn owner(&self) -> AssociationId {
        self.subject.association
    }
    fn file_completed(&mut self, name: &str, response: Option<&[u8]>) {
        self.model
            .track_file_completion(self.subject.association, name, response);
    }
    fn file_budget_refused(&mut self, id: u32, name: &str) {
        self.model
            .track_file_budget_refusal(self.subject.association, id, name);
    }
    fn set_time(&mut self, now: u64) {
        self.model.set_time(now);
    }
    fn report_queued(&mut self) {
        self.model.report_queued(self.subject.association);
    }
    fn report(&mut self, now: u64, maximum: usize) -> Result<Option<Vec<u8>>, FixedModelError> {
        let subject = self.subject;
        let policy = self.policy;
        self.model
            .poll_report(subject.association, now, maximum, |service, name| {
                crate::fixed_model::is_authorized_reference(policy, subject, service, name)
            })
    }
    fn file_write_permitted(&self, name: &str) -> bool {
        crate::fixed_model::is_authorized_reference(
            self.policy,
            self.subject,
            crate::authorization::AuthorizedService::FileWrite,
            name,
        )
    }
}
fn file_dispatch_error<E>(
    error: openiec61850_mms::file_service::FileError,
) -> FixedConnectionError<E> {
    FixedConnectionError::Dispatch(MmsDispatchError::Dispatch(
        openiec61850_mms::server::DispatchError::Handler(FixedModelError::File(error)),
    ))
}
fn queue_upload<S: ByteStream>(
    connection: &mut MmsConnection<S>,
    action: crate::files::UploadAction,
) -> Result<(), FixedConnectionError<S::Error>> {
    let result = match action {
        crate::files::UploadAction::Finished => Ok(()),
        crate::files::UploadAction::Request(bytes) => connection
            .runner_mut()
            .queue_server_request_retained_owned::<S::Error>(bytes)
            .map(|_| ()),
        crate::files::UploadAction::Complete(bytes) => connection
            .runner_mut()
            .complete_deferred_response_retained_owned::<S::Error>(bytes),
    };
    if result.is_err() && connection.runner_mut().prepared_server_output().is_some() {
        return Ok(());
    }
    result.map_err(|e| FixedConnectionError::Dispatch(MmsDispatchError::Runner(e)))
}

#[allow(
    clippy::too_many_lines,
    reason = "one transport state machine keeps reply and request accounting adjacent"
)]
fn pump_model<S: ByteStream, H: StatefulHandler>(
    connection: &mut MmsConnection<S>,
    context: OperationContext<'_>,
    now: u64,
    handler: &mut H,
) -> Result<MmsPumpStatus, FixedConnectionError<S::Error>> {
    context
        .checkpoint()
        .map_err(|stop| FixedConnectionError::Connection(stop.into()))?;
    let owner = handler.owner();
    handler.set_time(now);
    if handler
        .files()
        .is_some_and(|files| files.upload_expired(owner, now))
    {
        return Err(file_dispatch_error(
            openiec61850_mms::file_service::FileError::InvalidStructure("upload deadline"),
        ));
    }
    if connection.runner_mut().prepared_server_output().is_some() {
        // Admission may already be possible after an external flush. Queue the
        // saved packet before touching the stream, preserving FIFO order.
        let error = match connection
            .runner_mut()
            .retry_prepared_server_output::<S::Error>()
        {
            Ok(()) => return Ok(MmsPumpStatus::Progress),
            Err(error) => error,
        };
        let transmitted = connection
            .flush_transmit(context)
            .map_err(FixedConnectionError::Connection)?;
        return match transmitted {
            openiec61850_mms::connection::TpktTransmitStatus::Progress => {
                Ok(MmsPumpStatus::Progress)
            }
            openiec61850_mms::connection::TpktTransmitStatus::WouldBlock => {
                Ok(MmsPumpStatus::WouldBlock)
            }
            openiec61850_mms::connection::TpktTransmitStatus::Idle => Err(
                FixedConnectionError::Dispatch(MmsDispatchError::Runner(error)),
            ),
        };
    }
    if connection.runner_mut().server_services_ready() {
        let maximum = connection.runner_mut().server_framed_transmit_pdu_limit();
        if let Some(report) = handler.report(now, maximum).map_err(|error| {
            FixedConnectionError::Dispatch(MmsDispatchError::Dispatch(
                openiec61850_mms::server::DispatchError::Handler(error),
            ))
        })? {
            if let Err(error) = connection.runner_mut().queue_data::<S::Error>(&report) {
                // The model keeps its original pending report/control notification until
                // report_queued. Relieve pressure without receiving another operation.
                return match connection
                    .flush_transmit(context)
                    .map_err(FixedConnectionError::Connection)?
                {
                    openiec61850_mms::connection::TpktTransmitStatus::Progress => {
                        Ok(MmsPumpStatus::Progress)
                    }
                    openiec61850_mms::connection::TpktTransmitStatus::WouldBlock => {
                        Ok(MmsPumpStatus::WouldBlock)
                    }
                    openiec61850_mms::connection::TpktTransmitStatus::Idle => Err(
                        FixedConnectionError::Dispatch(MmsDispatchError::Runner(error)),
                    ),
                };
            }
            handler.report_queued();
        }
    }
    match connection
        .pump(context, now)
        .map_err(FixedConnectionError::Connection)?
    {
        MmsPumpStatus::Event(MmsEvent::Data(data)) => {
            use openiec61850_mms::{confirmed::decode_confirmed_request, file_service as wire};
            if data.first() == Some(&0x85) {
                let id =
                    openiec61850_mms::error_pdu::decode_cancel_request(&data).map_err(|_| {
                        file_dispatch_error(wire::FileError::InvalidStructure("cancel request"))
                    })?;
                let destination = handler
                    .files()
                    .and_then(|files| files.cancellable_upload_destination(owner, id))
                    .map(str::to_owned);
                connection
                    .runner_mut()
                    .respond_deferred_cancel_retained::<S::Error>(id, destination.is_some())
                    .or_else(|e| {
                        if connection.runner_mut().prepared_server_output().is_some() {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })
                    .map_err(|e| FixedConnectionError::Dispatch(MmsDispatchError::Runner(e)))?;
                // No I/O or reply dispatch occurs between retaining the ACK and fencing storage.
                if let Some(destination) = destination {
                    let cancelled = handler
                        .files()
                        .expect("cancellable upload")
                        .cancel_upload(owner, id);
                    debug_assert!(cancelled);
                    handler.file_completed(&destination, None);
                }
                return Ok(MmsPumpStatus::Progress);
            }
            // A malformed ObtainFile goes through normal tracked dispatch.
            // Only a decoded upload can reserve a deferred invocation or storage.
            if handler.files().is_some()
                && data.first() == Some(&0xa0)
                && decode_confirmed_request(&data).is_ok_and(|p| p.service.tag_number == 46)
                && let Ok((
                    id,
                    wire::BorrowedFileRequest::Obtain {
                        source,
                        destination,
                    },
                )) = wire::decode_file_request_borrowed(&data, wire::FileLimits::default())
            {
                let name = crate::files::FilePath::wire_name(destination);
                let allowed = name
                    .as_ref()
                    .is_ok_and(|name| handler.file_write_permitted(name.as_str()));
                let maximum = connection.runner_mut().server_framed_transmit_pdu_limit();
                if let Err(error) =
                    crate::files::FileService::check_upload_completion_budget(id, maximum)
                {
                    handler.file_budget_refused(
                        id,
                        name.as_ref()
                            .map_or("$MMS/ObtainFile", crate::files::FilePath::as_str),
                    );
                    return Err(file_dispatch_error(error));
                }
                connection
                    .runner_mut()
                    .begin_deferred_request::<S::Error>(&data)
                    .map_err(|e| FixedConnectionError::Dispatch(MmsDispatchError::Runner(e)))?;
                let action = handler
                    .files()
                    .expect("file service")
                    .begin_upload(owner, id, source, destination, allowed, now, maximum)
                    .map_err(file_dispatch_error)?;
                if let crate::files::UploadAction::Complete(bytes) = &action {
                    handler.file_completed(
                        name.as_ref()
                            .map_or("$MMS/ObtainFile", crate::files::FilePath::as_str),
                        Some(bytes),
                    );
                }
                queue_upload(connection, action)?;
                return Ok(MmsPumpStatus::Progress);
            }
            if matches!(data.first(), Some(0xa1 | 0xa2 | 0xa4)) {
                let destination = handler
                    .files()
                    .and_then(|files| files.upload_destination(owner).map(str::to_owned));
                if let Some(destination) = destination {
                    let correlated = connection
                        .runner_mut()
                        .validate_server_response::<S::Error>(&data);
                    if matches!(
                        correlated,
                        Err(MmsRunnerError::Server(
                            openiec61850_mms::server::ServerError::Confirmed(
                                openiec61850_mms::confirmed::ConfirmedError::UnknownInvokeId(_),
                            )
                        ))
                    ) {
                        return Ok(MmsPumpStatus::Progress);
                    }
                    correlated
                        .map_err(|e| FixedConnectionError::Dispatch(MmsDispatchError::Runner(e)))?;
                    let requires_permission = handler
                        .files()
                        .expect("active upload")
                        .upload_requires_write_permission(owner);
                    let allowed =
                        !requires_permission || handler.file_write_permitted(&destination);
                    let maximum = connection.runner_mut().server_framed_transmit_pdu_limit();
                    let action = handler
                        .files()
                        .expect("file service")
                        .advance_upload(owner, &data, allowed, maximum)
                        .map_err(file_dispatch_error)?;
                    if let crate::files::UploadAction::Complete(bytes) = &action {
                        handler.file_completed(&destination, Some(bytes));
                    }
                    connection
                        .runner_mut()
                        .complete_server_request::<S::Error>(&data)
                        .map_err(|e| FixedConnectionError::Dispatch(MmsDispatchError::Runner(e)))?;
                    queue_upload(connection, action)?;
                    return Ok(MmsPumpStatus::Progress);
                }
            }
            let dispatched = connection
                .runner_mut()
                .dispatch_confirmed_pdu::<S::Error, _>(&data, handler)
                .map_err(FixedConnectionError::Dispatch);
            if let Err(error) = dispatched
                && connection.runner_mut().prepared_server_output().is_none()
            {
                return Err(error);
            }
            Ok(MmsPumpStatus::Progress)
        }
        status => Ok(status),
    }
}

#[cfg(all(test, feature = "std"))]
#[path = "fixed_connection/shared_tests.rs"]
mod shared_tests;

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::authorization::{
        AuthenticationEvidence, AuthorizationEffect, AuthorizationLimits, AuthorizationRule,
        AuthorizedService, RuleSetAuthorization,
    };
    use crate::fixed_model::{FixedModelLimits, FixedVariable};
    use crate::report_control::AssociationId;
    use core::convert::Infallible;
    use openiec61850_acse::{
        AssociateDiagnostic, AssociateRequest, AssociateResponse, AssociateResult,
        DecodeLimits as AcseLimits,
    };
    use openiec61850_ber::ObjectIdentifier;
    use openiec61850_mms::connection::{MmsAcceptStatus, StdMmsConnection, StdMmsListener};
    use openiec61850_mms::data::Data;
    use openiec61850_mms::runner::{MmsRunner, OwnedData, ReadResult};
    use openiec61850_mms::server::ServerPolicy;
    use openiec61850_mms::services::NameListLimits;
    use openiec61850_mms::variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
    };
    use openiec61850_mms::{BitString, DecodeLimits as MmsLimits, InitiateRequest};
    use openiec61850_osi::{SessionConnectionOptions, SessionRunnerConfig, TpktStreamLimits};
    use openiec61850_platform::{MonotonicClock, NeverCancel, OperationContext, TcpError};
    use openiec61850_presentation::{
        ContextDefinition, ContextResult, ContextResultKind, DecodeLimits as PresentationLimits,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::thread;

    pub(super) struct Clock;

    #[derive(Clone, Copy, Eq, PartialEq)]
    enum ClientStep {
        Identify,
        Devices,
        Nodes,
        ReadInitial,
        Write,
        ReadUpdated,
        Release,
    }

    impl MonotonicClock for Clock {
        fn now_ms(&self) -> u64 {
            1
        }
    }

    fn oid(arcs: &[u32]) -> ObjectIdentifier {
        ObjectIdentifier::new(arcs.to_vec()).expect("OID")
    }

    fn framing() -> TpktStreamLimits {
        TpktStreamLimits {
            maximum_packet_len: 1_024,
            maximum_pending_transmit: 8_192,
        }
    }

    pub(super) fn initiator() -> MmsRunner {
        initiator_with_detail(None)
    }

    pub(super) fn initiator_with_detail(detail: Option<u32>) -> MmsRunner {
        let transfer = oid(&[2, 1, 1]);
        let contexts = [
            ContextDefinition {
                identifier: 1,
                abstract_syntax: oid(&[2, 2, 1, 0, 1]),
                transfer_syntaxes: vec![transfer.clone()],
            },
            ContextDefinition {
                identifier: 3,
                abstract_syntax: oid(&[1, 0, 9506, 2, 1]),
                transfer_syntaxes: vec![transfer],
            },
        ];
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        };
        MmsRunner::initiator::<TcpError>(
            0x1111,
            framing(),
            4_096,
            SessionRunnerConfig::default(),
            SessionConnectionOptions {
                version: 2,
                session_requirements: Some(2),
                ..SessionConnectionOptions::default()
            },
            PresentationLimits::default(),
            None,
            None,
            &contexts,
            1,
            3,
            AcseLimits::default(),
            MmsLimits::default(),
            AssociateRequest {
                application_context: &application_context,
                called: None,
                calling: None,
                authentication: None,
                application_context_names: &[],
                implementation_information: None,
                user_information: &[],
            },
            InitiateRequest {
                local_detail_calling: detail,
                proposed_max_outstanding_calling: 2,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: bits,
                services_supported_calling: bits,
            },
            90,
        )
        .expect("initiator")
    }

    pub(super) fn responder() -> MmsRunner {
        let bits = BitString {
            unused_bits: 4,
            bytes: &[0xf0],
        };
        MmsRunner::responder::<TcpError>(
            0x2222,
            framing(),
            4_096,
            SessionRunnerConfig::default(),
            PresentationLimits::default(),
            1,
            3,
            AcseLimits::default(),
            MmsLimits::default(),
            ServerPolicy {
                max_confirmed_pdu_size: 1_024,
                local_detail_called: None,
                max_outstanding_calling: 2,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: bits,
                services_supported: bits,
            },
        )
        .expect("responder")
    }

    pub(super) fn model() -> FixedMmsModel {
        let mut encoded_value = Vec::new();
        openiec61850_mms::data::encode_data(&Data::Boolean(false), &mut encoded_value)
            .expect("boolean");
        FixedMmsModel::new_variables(
            b"open-libiec61850",
            b"fixed-live",
            env!("CARGO_PKG_VERSION").as_bytes(),
            vec![FixedVariable {
                domain: b"LD0".to_vec(),
                item: b"LLN0$ST$Mod$stVal".to_vec(),
                encoded_value,
            }],
            FixedModelLimits::default(),
        )
        .expect("model")
    }

    #[test]
    fn oversized_identify_becomes_correlated_resource_refusal_at_dispatch() {
        use openiec61850_mms::{
            confirmed::{decode_identify_response, encode_identify_request},
            error_pdu::{ErrorClass, decode_confirmed_error},
        };
        let mut model = model();
        let mut request = Vec::new();
        encode_identify_request(128, &mut request);
        let full = model.dispatch(&request).unwrap();
        let reply = model
            .handle_pdu_with_response_limit(&request, full.len() - 1)
            .unwrap();
        let error = decode_confirmed_error(&reply).unwrap();
        assert_eq!(error.invoke_id, 128);
        assert_eq!(
            error.service_error.error_class,
            ErrorClass { class: 3, value: 0 }
        );
        assert!(matches!(
            model.handle_pdu_with_response_limit(&request, reply.len() - 1),
            Err(FixedModelError::Confirmed(_))
        ));
        let response = model
            .handle_pdu_with_response_limit(&request, full.len())
            .unwrap();
        assert_eq!(decode_identify_response(&response).unwrap().0, 128);
        assert_eq!(response, full);
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "one ordered live TCP scenario proves fixed-model runner integration"
    )]
    fn live_connection_dispatches_fixed_model_services() {
        static CLOCK: Clock = Clock;
        static CANCELLATION: NeverCancel = NeverCancel;
        let context = OperationContext::new(100, &CLOCK, &CANCELLATION);
        let listener = StdMmsListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("listener");
        let address = listener.local_address().expect("address");
        let mut client_runner = initiator();
        client_runner
            .begin::<TcpError>(None, None, Some(8))
            .expect("begin");
        let mut client =
            StdMmsConnection::connect(address, context, client_runner).expect("connect");
        let server_connection = loop {
            match listener
                .accept_with(|_| Ok::<_, Infallible>(responder()))
                .expect("accept")
            {
                MmsAcceptStatus::Accepted(connection) => break *connection,
                MmsAcceptStatus::WouldBlock => thread::yield_now(),
            }
        };
        let mut server = FixedMmsServerConnection::new(server_connection, model());
        let subject = AuthorizationSubject {
            association: AssociationId(1),
            principal: Some("loopback-test"),
            evidence: AuthenticationEvidence {
                acse: true,
                tls: false,
            },
        };
        let mut policy = RuleSetAuthorization::new(AuthorizationLimits::default()).expect("policy");
        for service in [AuthorizedService::Read, AuthorizedService::Write] {
            policy
                .add_rule(AuthorizationRule {
                    effect: AuthorizationEffect::Permit,
                    principal: Some("loopback-test".to_owned()),
                    service,
                    object_prefix: String::new(),
                    require_acse: true,
                    require_tls: false,
                })
                .expect("permit rule");
        }
        let application_context = oid(&[1, 0, 9506, 2, 3]);
        let transfer = oid(&[2, 1, 1]);
        let results = [
            ContextResult {
                result: ContextResultKind::Acceptance,
                transfer_syntax: Some(transfer.clone()),
                provider_reason: None,
            },
            ContextResult {
                result: ContextResultKind::Acceptance,
                transfer_syntax: Some(transfer),
                provider_reason: None,
            },
        ];
        let variable = ObjectName::DomainSpecific {
            domain_id: b"LD0",
            item_id: b"LLN0$ST$Mod$stVal",
        };
        let mut step = ClientStep::Identify;
        let mut released = false;
        for _ in 0..10_000 {
            if let MmsPumpStatus::Event(event) = client.pump(context, 1).expect("client pump") {
                match event {
                    MmsEvent::Associated(_) => client
                        .runner_mut()
                        .queue_identify::<TcpError>(1, 90)
                        .expect("Identify"),
                    MmsEvent::Data(data) => match step {
                        ClientStep::Identify => {
                            let identity = client
                                .runner_mut()
                                .accept_identify_response::<TcpError>(&data, 1)
                                .expect("identity");
                            assert_eq!(identity.vendor_name, b"open-libiec61850");
                            assert_eq!(identity.model_name, b"fixed-live");
                            client
                                .runner_mut()
                                .queue_logical_devices::<TcpError>(2, 90, None)
                                .expect("devices");
                            step = ClientStep::Devices;
                        }
                        ClientStep::Devices => {
                            let page = client
                                .runner_mut()
                                .accept_logical_devices::<TcpError>(
                                    &data,
                                    1,
                                    NameListLimits::default(),
                                )
                                .expect("devices response");
                            assert_eq!(page.identifiers, [b"LD0".to_vec()]);
                            client
                                .runner_mut()
                                .queue_logical_nodes::<TcpError>(3, 90, b"LD0", None)
                                .expect("nodes");
                            step = ClientStep::Nodes;
                        }
                        ClientStep::Nodes => {
                            let page = client
                                .runner_mut()
                                .accept_logical_nodes::<TcpError>(
                                    &data,
                                    1,
                                    NameListLimits::default(),
                                )
                                .expect("nodes response");
                            assert_eq!(page.logical_nodes, [b"LLN0".to_vec()]);
                            client
                                .runner_mut()
                                .queue_read::<TcpError>(
                                    4,
                                    90,
                                    &ReadRequest {
                                        specification_with_result: false,
                                        variables: VariableAccess::ListOfVariables(vec![variable]),
                                    },
                                    VariableAccessLimits::default(),
                                )
                                .expect("initial Read");
                            step = ClientStep::ReadInitial;
                        }
                        ClientStep::ReadInitial | ClientStep::ReadUpdated => {
                            let values = client
                                .runner_mut()
                                .accept_read_response::<TcpError>(
                                    &data,
                                    1,
                                    VariableAccessLimits::default(),
                                )
                                .expect("Read response");
                            let expected = step == ClientStep::ReadUpdated;
                            assert_eq!(values, [ReadResult::Success(OwnedData::Boolean(expected))]);
                            if step == ClientStep::ReadInitial {
                                client
                                    .runner_mut()
                                    .queue_write::<TcpError>(
                                        5,
                                        90,
                                        &WriteRequest {
                                            variables: VariableAccess::ListOfVariables(vec![
                                                variable,
                                            ]),
                                            values: vec![Data::Boolean(true)],
                                        },
                                        VariableAccessLimits::default(),
                                    )
                                    .expect("Write");
                                step = ClientStep::Write;
                            } else {
                                client
                                    .runner_mut()
                                    .begin_release::<TcpError>(None)
                                    .expect("release");
                                step = ClientStep::Release;
                            }
                        }
                        ClientStep::Write => {
                            let results = client
                                .runner_mut()
                                .accept_write_response::<TcpError>(
                                    &data,
                                    1,
                                    VariableAccessLimits::default(),
                                )
                                .expect("Write response");
                            assert_eq!(results, [WriteResult::Success]);
                            client
                                .runner_mut()
                                .queue_read::<TcpError>(
                                    6,
                                    90,
                                    &ReadRequest {
                                        specification_with_result: false,
                                        variables: VariableAccess::ListOfVariables(vec![variable]),
                                    },
                                    VariableAccessLimits::default(),
                                )
                                .expect("updated Read");
                            step = ClientStep::ReadUpdated;
                        }
                        ClientStep::Release => panic!("unexpected data during release"),
                    },
                    MmsEvent::Released => {
                        released = true;
                        break;
                    }
                    _ => {}
                }
            }
            if let MmsPumpStatus::Event(event) = server
                .pump_authorized(context, 1, subject, &policy)
                .expect("authorized server pump")
            {
                match event {
                    MmsEvent::AssociationRequested { .. } => server
                        .connection_mut()
                        .respond_association(
                            None,
                            None,
                            &results,
                            AssociateResponse {
                                application_context: &application_context,
                                result: AssociateResult::Accepted,
                                diagnostic: AssociateDiagnostic::User(0),
                                responding: None,
                                authentication: None,
                                application_context_names: &[],
                                implementation_information: None,
                                user_information: &[],
                            },
                        )
                        .expect("association response"),
                    MmsEvent::ReleaseRequested { .. } => server
                        .connection_mut()
                        .runner_mut()
                        .respond_release::<TcpError>(None)
                        .expect("release response"),
                    _ => {}
                }
            }
            thread::yield_now();
        }
        assert!(
            released,
            "fixed model service sequence did not release over TCP"
        );
    }
}

#[cfg(test)]
#[path = "fixed_connection/portable_tests.rs"]
mod portable_tests;
