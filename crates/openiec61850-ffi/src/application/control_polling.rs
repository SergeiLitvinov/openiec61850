//! Explicit command polling on the retained original client session.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OpenIec61850Bytes, OpenIec61850ControlCommand,
    OpenIec61850ControlOutcome, OpenIec61850IedClient, boundary, bytes, deadline, decode_data,
    handle, mem, ranges_overlap,
};
use openiec61850_mms::ied::control::{
    CommandTermination, ControlAction, ControlChecks, ControlCommand, ControlOrigin,
};

/// Queue an explicit control step without I/O, operation=15. Actions 1=Select,
/// 2=Operate,3=Cancel,4=wait enhanced termination. Only 1..3 use command inputs.
/// operate_at is empty or exactly 8 IEC UTC octets. Input is copied before return.
/// Local rejection preserves the retained session; accepted-step failure disconnects
/// with uncertain remote state. No implicit selection, Cancel, retry or replay.
/// Copy the latest complete outcome with control_result; enhanced Write acceptance
/// still needs action 4. Use control_reconcile actions 5/6 for pure reconcile/finish.
/// # Safety
/// Exclusive live client and readable, disjoint command spans; callback lifetimes apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_begin_control_step(
    client: *mut OpenIec61850IedClient,
    action: u32,
    input: OpenIec61850ControlCommand,
    operate_at: OpenIec61850Bytes,
    timeout_ms: u32,
) -> i32 {
    boundary(|| {
        let action = match action {
            1 => ControlAction::Select,
            2 => ControlAction::Operate,
            3 => ControlAction::Cancel,
            4 => ControlAction::WaitTermination,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        let command = if action == ControlAction::WaitTermination {
            None
        } else {
            if input.origin_category > 8
                || input.test > 1
                || input.synchrocheck > 1
                || input.interlock > 1
            {
                return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
            }
            let value = unsafe { bytes(input.value, 65000)? };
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
            Some((value, origin, scheduled))
        };
        let borrowed = if let Some((value, origin, scheduled)) = &command {
            Some(ControlCommand {
                value: decode_data(value).map_err(|_| OPENIEC61850_STATUS_MALFORMED_INPUT)?,
                origin: ControlOrigin {
                    category: input.origin_category,
                    identifier: origin,
                },
                timestamp: input.timestamp,
                operate_at: *scheduled,
                test: input.test == 1,
                checks: ControlChecks::new(input.synchrocheck == 1, input.interlock == 1),
            })
        } else {
            None
        };
        let client = unsafe { handle(client)? };
        if client.pending.is_some()
            || client.control_step.is_some()
            || client.control_open.is_some()
            || client.report.is_none()
        {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let end = deadline(&client.clock, timeout_ms)?;
        super::polling::checkpoint(client, end)?;
        let state = client
            .control
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let step = state
            .begin_step(&mut client.client, action, borrowed.as_ref(), end)
            .map_err(|error| client.failure.record(error))?;
        client.control = None;
        super::polling::register(client, 15, step.initial_invoke_id(), end);
        client.control_result = OpenIec61850ControlOutcome::default();
        client.control_step = Some(step);
        Ok(())
    })
}
/// Copy the last completed control polling outcome without I/O. Valid after operation 15
/// completes, including a retained LastApplError before a failed acknowledgement. kind=0
/// means selection/cancellation or enhanced/scheduled acknowledgement,1=normal immediate
/// accepted,2=positive termination,3=negative termination. No pending/partial result.
/// # Safety
/// Live exclusive client and aligned disjoint caller-owned output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_control_result(
    client: *mut OpenIec61850IedClient,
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
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        if client.pending.is_some() || !client.control_result_ready {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        unsafe {
            outcome.write(client.control_result);
        }
        Ok(())
    })
}
/// Pure local control transition, without clock/transport access: action 5 acknowledges
/// an application-reconciled normal scheduled outcome; action 6 finishes a session with
/// no pending selection/command. Action 5 is not proof of physical completion. Errors
/// preserve session ownership. Does not alter the last polling outcome.
/// # Safety
/// Exclusive live client; no concurrent poll or callback re-entry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_control_reconcile(
    client: *mut OpenIec61850IedClient,
    action: u32,
) -> i32 {
    boundary(|| {
        if action != 5 && action != 6 {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        if client.pending.is_some() {
            return Err(OPENIEC61850_STATUS_INVALID_STATE);
        }
        let session = client
            .control
            .as_mut()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let result = if action == 5 {
            session.acknowledge_scheduled_outcome(&mut client.client)
        } else {
            session.finish(&mut client.client)
        };
        result.map_err(|error| client.failure.record(error))?;
        if action == 6 {
            client.control = None;
        }
        Ok(())
    })
}
pub(super) fn outcome(value: CommandTermination) -> OpenIec61850ControlOutcome {
    match value {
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
}
