//! Persistent commands retained inside the owning C client; no self-referential FFI allocations.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_REMOTE_ERROR, OpenIec61850Bytes,
    OpenIec61850ControlCommand, OpenIec61850ControlOutcome, OpenIec61850IedClient,
    OperationContext, blocking, blocking_control, boundary, bytes, deadline, decode_data, handle,
    mem, ranges_overlap, text,
};
use openiec61850_mms::ied::control::{
    CommandTermination, ControlChecks, ControlCommand, ControlOrigin,
};
/// Read online metadata and retain a command session. The client is exclusively reserved until
/// finish or destruction; ordinary client operations return INVALID_STATE while reserved.
/// # Safety
/// Exclusive client and readable reference span. Reports/cancellation contracts still apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_control_open(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 259)? };
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        let end = deadline(&client.clock, timeout_ms)?;
        client.failure.clear();
        let state = {
            let mut adapter = blocking(
                &mut client.client,
                client.report,
                client.brcb_session.as_ref(),
            )?;
            let control = adapter
                .control(
                    &name,
                    OperationContext::new(end, &client.clock, client.cancellation.as_ref()),
                )
                .map_err(|error| client.failure.record(error))?;
            control.suspend()
        };
        client.control = Some(state);
        Ok(())
    })
}
/// Queue online ctlModel/Oper metadata lookup without I/O, operation=14.
/// Completion retains the same exclusive session as control_open. Use control_step
/// explicitly afterwards; no command is issued here. Requires an installed report sink.
/// A fixed deadline covers both requests; no partial session or automatic retry.
/// # Safety
/// Exclusive live client and readable reference span, copied before return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_control_open(
    client: *mut OpenIec61850IedClient,
    name: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let name = unsafe { text(name, 259)? };
        let client = unsafe { handle(client)? };
        super::polling::require_idle(client)?;
        if client.report.is_none() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let lookup = client
            .client
            .begin_control_open(&name, end)
            .map_err(|error| client.failure.record(error))?;
        super::polling::register(client, 14, lookup.initial_invoke_id(), end);
        client.control_open = Some(lookup);
        Ok(())
    })
}
/// Step a retained command: 1=select,2=operate,3=Cancel,4=wait enhanced termination,
/// 5=acknowledge reconciled normal scheduled outcome,6=finish (requires no pending command).
/// Input is required only for actions 1..3. operate_at empty means immediate; exactly 8 bytes
/// supplies scheduled IEC UTC. Reuse identical command parameters across select/operate/Cancel.
/// Actions 4..6 ignore input. Failed network steps discard the session; uncertain state disconnects.
/// Each step has its own fixed timeout; time between calls does not renew the peer's selection.
/// # Safety
/// Exclusive live client, readable input spans and aligned disjoint outcome. No concurrent poll.
/// For action 5 the application must already have reconciled the actual scheduled outcome.
#[unsafe(no_mangle)]
#[allow(
    clippy::too_many_lines,
    reason = "one exclusive command transaction keeps input validation and outcome ownership together"
)]
pub unsafe extern "C" fn openiec61850_ied_client_control_step(
    client: *mut OpenIec61850IedClient,
    action: u32,
    input: OpenIec61850ControlCommand,
    operate_at: OpenIec61850Bytes,
    timeout_ms: u32,
    outcome: *mut OpenIec61850ControlOutcome,
) -> i32 {
    boundary(|| {
        if !(1..=6).contains(&action)
            || outcome.is_null()
            || !outcome.is_aligned()
            || ranges_overlap(
                client.cast(),
                mem::size_of::<OpenIec61850IedClient>(),
                outcome.cast(),
                mem::size_of::<OpenIec61850ControlOutcome>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let (encoded, origin, scheduled) = if action <= 3 {
            if input.origin_category > 8
                || input.test > 1
                || input.synchrocheck > 1
                || input.interlock > 1
            {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            let encoded = unsafe { bytes(input.value, 65000)? };
            let origin = unsafe { bytes(input.origin_identifier, 64)? };
            let time = unsafe { bytes(operate_at, 8)? };
            let scheduled = if time.is_empty() {
                None
            } else {
                Some(
                    time.try_into()
                        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?,
                )
            };
            (encoded, origin, scheduled)
        } else {
            (Vec::new(), Vec::new(), None)
        };
        let command = if action <= 3 {
            Some(ControlCommand {
                value: decode_data(&encoded).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
                origin: ControlOrigin {
                    category: input.origin_category,
                    identifier: &origin,
                },
                timestamp: input.timestamp,
                operate_at: scheduled,
                test: input.test == 1,
                checks: ControlChecks::new(input.synchrocheck == 1, input.interlock == 1),
            })
        } else {
            None
        };
        let client = unsafe { handle(client)? };
        let end = deadline(&client.clock, timeout_ms)?;
        if action == 6
            && client
                .control
                .as_ref()
                .is_some_and(openiec61850_mms::ied::control::ControlContinuation::pending)
        {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let state = client
            .control
            .take()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        client.failure.clear();
        unsafe { outcome.write(OpenIec61850ControlOutcome::default()) };
        let context = OperationContext::new(end, &client.clock, client.cancellation.as_ref());
        let mut adapter = match blocking_control(
            &mut client.client,
            client.report,
            client.brcb_session.as_ref(),
        ) {
            Ok(value) => value,
            Err(error) => {
                client.control = Some(state);
                return Err(error);
            }
        };
        let mut control = adapter
            .resume_control(state)
            .map_err(|error| client.failure.record(error))?;
        let mut result = OpenIec61850ControlOutcome::default();
        let operation = match action {
            1 => control.select(
                command.as_ref().ok_or(OPENIEC61850_STATUS_INVALID_STATE)?,
                context,
            ),
            2 => control.operate(
                command.as_ref().ok_or(OPENIEC61850_STATUS_INVALID_STATE)?,
                context,
            ),
            3 => control.cancel(
                command.as_ref().ok_or(OPENIEC61850_STATUS_INVALID_STATE)?,
                context,
            ),
            4 => control.wait_termination(context).map(|termination| {
                result = match termination {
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
                };
            }),
            5 => control.acknowledge_scheduled_outcome(),
            _ => Ok(()),
        };
        if let Err(error) = operation {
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
                };
            }
            return Err(client.failure.record(error));
        }
        if action == 2 && !control.pending() {
            result.kind = 1;
        }
        if action != 6 {
            client.control = Some(control.suspend());
        }
        unsafe { outcome.write(result) };
        if result.kind == 3 {
            Err(OPENIEC61850_STATUS_REMOTE_ERROR)
        } else {
            Ok(())
        }
    })
}
