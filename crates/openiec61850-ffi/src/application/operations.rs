//! Bounded application operations composed from the owned Rust client.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_OPERATION_FAILED,
    OPENIEC61850_STATUS_REMOTE_ERROR, OpenIec61850Bytes, OpenIec61850IedClient, OperationContext,
    blocking, boundary, bytes, deadline, decode_data, handle, mem, ranges_overlap, text,
};
use openiec61850_mms::{
    client::discovery::DiscoveryLimits,
    ied::control::{
        CommandTermination, ControlChecks, ControlCommand, ControlModel, ControlOrigin,
    },
    variable_access::type_description::{TypeLimits, encode_type},
};
use std::ffi::c_void;
/// Discovery callback, issued only after the complete scan and metadata encoding succeed.
/// kind 0: domain (empty item/schema); kind 1: variable with complete TypeDescription BER.
/// Bytes are borrowed only for the callback. Domains are delivered even when empty.
/// Return 1 to continue; other values stop local delivery without repeating network discovery.
pub type OpenIec61850DiscoveryCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        u32,
        OpenIec61850Bytes,
        OpenIec61850Bytes,
        OpenIec61850Bytes,
        u8,
    ) -> u8,
>;
fn span(value: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: value.as_ptr(),
        length: value.len(),
    }
}
/// Complete online discovery of domain-specific named variables and their type metadata.
/// Bounds: 256 pages/domains, 4096 variables, 65536 type nodes, 1 MiB identifiers,
/// and 16 MiB encoded type metadata. Does not infer CDCs or claim an atomic peer snapshot.
/// # Safety
/// Exclusive live client and valid bounded callback/context; callback cannot reenter/unwind.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_discover(
    client: *mut OpenIec61850IedClient,
    callback: OpenIec61850DiscoveryCallback,
    user: *mut c_void,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let callback = callback.ok_or(OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let model = blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?
        .discover(DiscoveryLimits::default(), context)
        .map_err(|error| client.failure.record(error))?;
        let mut schemas = Vec::new();
        let mut total = 0usize;
        for domain in model.domains() {
            for variable in domain.variables() {
                context
                    .checkpoint()
                    .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
                let mut schema = Vec::new();
                encode_type(
                    &variable.attributes().description,
                    TypeLimits::default(),
                    &mut schema,
                )
                .map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
                total = total
                    .checked_add(schema.len())
                    .filter(|v| *v <= 16 * 1024 * 1024)
                    .ok_or(OPENIEC61850_STATUS_OPERATION_FAILED)?;
                schemas.push(schema);
            }
        }
        let mut schemas = schemas.iter();
        for domain in model.domains() {
            context
                .checkpoint()
                .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
            if unsafe { callback(user, 0, span(domain.name()), span(&[]), span(&[]), 0) } != 1 {
                return Err(OPENIEC61850_STATUS_OPERATION_FAILED);
            }
            for variable in domain.variables() {
                context
                    .checkpoint()
                    .map_err(|_| OPENIEC61850_STATUS_OPERATION_FAILED)?;
                let schema = schemas.next().ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
                if unsafe {
                    callback(
                        user,
                        1,
                        span(domain.name()),
                        span(variable.name()),
                        span(schema),
                        u8::from(variable.attributes().deletable),
                    )
                } != 1
                {
                    return Err(OPENIEC61850_STATUS_OPERATION_FAILED);
                }
            }
        }
        Ok(())
    })
}
/// Immediate control parameters, with an explicit timestamp and origin.
/// Scheduled control needs a persistent command lifecycle and is not inferred by this function.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ControlCommand {
    /// Complete MMS Data BER for ctlVal; validated against online Oper metadata.
    pub value: OpenIec61850Bytes,
    /// IEC origin category, 0..8.
    pub origin_category: u8,
    /// Origin identifier, maximum 64 octets.
    pub origin_identifier: OpenIec61850Bytes,
    /// Caller-supplied IEC UTC timestamp, including quality byte.
    pub timestamp: [u8; 8],
    /// Boolean flags, each strictly 0 or 1.
    pub test: u8,
    /// Request synchrocheck.
    pub synchrocheck: u8,
    /// Request interlock checking.
    pub interlock: u8,
}
/// Correlated result, never interpreted as proof of a physical outcome for normal control.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ControlOutcome {
    /// 0=no confirmed outcome, 1=normal Oper accepted, 2=positive enhanced termination,
    /// 3=negative enhanced termination (function returns REMOTE_ERROR).
    pub kind: u32,
    /// LastApplError code for kind 3.
    pub error: i64,
    /// Additional cause for kind 3.
    pub additional_cause: i64,
}
/// Execute one immediate managed command: metadata, optional SBO selection, Oper, and enhanced
/// termination under one deadline and cancellation token. Never replays, synthesizes success,
/// silently cancels, or acknowledges an uncertain command. Uncertain control drops association.
/// A report handler is required for unrelated reports. Normal acceptance is not termination.
/// # Safety
/// Exclusive live client, readable spans and aligned writable outcome, all mutually disjoint.
/// Callback contracts of the client still apply. Outcome is initialized before any network I/O.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "one exclusive command transaction keeps input validation and outcome ownership together"
)]
pub unsafe extern "C" fn openiec61850_ied_client_control(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    input: OpenIec61850ControlCommand,
    timeout_ms: u32,
    outcome: *mut OpenIec61850ControlOutcome,
) -> i32 {
    boundary(|| {
        if outcome.is_null()
            || !outcome.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                outcome.cast(),
                mem::size_of::<OpenIec61850ControlOutcome>(),
            )
            || input.origin_category > 8
            || input.test > 1
            || input.synchrocheck > 1
            || input.interlock > 1
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let name = unsafe { text(name, 259)? };
        let encoded = unsafe { bytes(input.value, 65000)? };
        let origin = unsafe { bytes(input.origin_identifier, 64)? };
        let value = decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?;
        let command = ControlCommand {
            value,
            origin: ControlOrigin {
                category: input.origin_category,
                identifier: &origin,
            },
            timestamp: input.timestamp,
            operate_at: None,
            test: input.test == 1,
            checks: ControlChecks::new(input.synchrocheck == 1, input.interlock == 1),
        };
        let client = unsafe { handle(client)? };
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        unsafe {
            outcome.write(OpenIec61850ControlOutcome::default());
        }
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let mut adapter = blocking(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        )?;
        let mut control = adapter
            .control(&name, context)
            .map_err(|error| client.failure.record(error))?;
        let model = control.model();
        if matches!(model, ControlModel::SboNormal | ControlModel::SboEnhanced) {
            control
                .select(&command, context)
                .map_err(|error| client.failure.record(error))?;
        }
        if let Err(operation_error) = control.operate(&command, context) {
            if let Some(CommandTermination::Failure {
                error,
                additional_cause,
            }) = control.termination()
            {
                unsafe {
                    outcome.write(OpenIec61850ControlOutcome {
                        kind: 3,
                        error,
                        additional_cause,
                    });
                }
                return Err(OPENIEC61850_STATUS_REMOTE_ERROR);
            }
            return Err(client.failure.record(operation_error));
        }
        let result = if matches!(
            model,
            ControlModel::DirectEnhanced | ControlModel::SboEnhanced
        ) {
            match control
                .wait_termination(context)
                .map_err(|error| client.failure.record(error))?
            {
                CommandTermination::Success => OpenIec61850ControlOutcome {
                    kind: 2,
                    ..Default::default()
                },
                CommandTermination::Failure {
                    error,
                    additional_cause,
                } => OpenIec61850ControlOutcome {
                    kind: 3,
                    error,
                    additional_cause,
                },
            }
        } else {
            OpenIec61850ControlOutcome {
                kind: 1,
                ..Default::default()
            }
        };
        unsafe {
            outcome.write(result);
        }
        if result.kind == 3 {
            Err(OPENIEC61850_STATUS_REMOTE_ERROR)
        } else {
            Ok(())
        }
    })
}
