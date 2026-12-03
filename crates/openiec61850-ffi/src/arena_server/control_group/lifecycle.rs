//! Fair due work, original-target completion, retained output and administrative teardown.
use super::dispatch::{Handler, valid_policy};
use super::{
    ARG, BorrowedDataValues, BorrowedVariables, CommandTermination, ControlCompletion,
    ControlState, Group, Initialized, OpenIec61850ArenaServerControlGroupPolicy,
    OpenIec61850ArenaServerControlGroupPoll, OpenIec61850ArenaServerControlState,
    OpenIec61850ArenaServerRcbAssociation, SMALL, STATE, boundary, c_void, failure, ptr, read,
    region, separate,
};
use openiec61850_mms::server::control::ControlOutcome;
/// Attempt at most one due timer, inspecting at most budget source controls with a retained cursor.
/// Device polling uses each admitted command's original owner/generation, including after disconnect.
/// Zero budget does no timer work. Per-attempt refusal is copied into out.status; top-level OK
/// means a valid inspection, not actuator success. Missing callback/clock/model refusal preserves out.
/// # Safety
/// Original exclusive group/model and writable out mutually disjoint. Same temporary callback
/// contract as group_handle; operate is required. Policy association is not used to relabel timers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_poll(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaServerControlGroupPolicy,
    now: u64,
    budget: usize,
    out: *mut OpenIec61850ArenaServerControlGroupPoll,
) -> i32 {
    boundary(|| {
        valid_policy(policy)?;
        if policy.operate.is_none() {
            return Err(ARG);
        }
        let s = unsafe { read(arena, length)? };
        s.owner(model, model_length)?;
        s.external(out, 1)?;
        s.clock(now)?;
        let mut actuator = Handler {
            policy,
            value: s.callback_value,
        };
        let result = unsafe {
            crate::arena_server::model::with_model(model, model_length, |m| {
                s.runtime.poll_next(m, now, budget, &mut actuator)
            })
        }?;
        let mut info = OpenIec61850ArenaServerControlGroupPoll {
            index: usize::MAX,
            ..Default::default()
        };
        if let Some(result) = result {
            info.index = result.index;
            info.association = OpenIec61850ArenaServerRcbAssociation {
                id: result.association.id,
                generation: result.association.generation,
            };
            match result.result {
                Ok(None) => {}
                Ok(Some(ControlOutcome::Completed)) => info.outcome = 1,
                Ok(Some(ControlOutcome::Scheduled)) => info.outcome = 2,
                Ok(Some(ControlOutcome::AwaitingTermination)) => info.outcome = 3,
                Err(error) => info.status = failure(&error),
            }
        }
        unsafe { out.write(info) };
        Ok(())
    })
}
/// Complete one exact original control by source index. No feedback/report/log mutation is inferred.
/// success is 0/1, cause a u16 and zero on success. Ownership includes the exact original generation.
/// # Safety
/// Original exclusive live group/model; no concurrent dispatch, publication, callbacks or teardown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_complete(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    index: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    number: u32,
    success: u32,
    cause: u32,
) -> i32 {
    boundary(|| {
        let number = u8::try_from(number).map_err(|_| ARG)?;
        let cause = u16::try_from(cause).map_err(|_| ARG)?;
        if success > 1 || (success == 1 && cause != 0) {
            return Err(ARG);
        }
        let s = unsafe { read(arena, length)? };
        s.owner(model, model_length)?;
        // The original registered Oper name is retained in target registration, not reconstructed
        // from an arbitrary table index or caller-supplied spelling.
        let oper = s.runtime.control(index).ok_or(ARG)?.oper_name();
        unsafe {
            crate::arena_server::model::with_model_mut(model, model_length, |m, candidates| {
                s.runtime
                    .complete(
                        m,
                        oper,
                        ControlCompletion {
                            association: association.into(),
                            number,
                            termination: if success == 1 {
                                CommandTermination::Success
                            } else {
                                CommandTermination::Failure {
                                    additional_cause: cause,
                                }
                            },
                            variables: BorrowedVariables::from_names(&[]),
                            values: BorrowedDataValues::from_slice(&[]),
                        },
                        candidates,
                    )
                    .map_err(|e| failure(&e))
            })
        }?
    })
}
/// Copy one original control lifecycle and this connection's pending information size.
/// # Safety
/// Live exclusive group and writable out outside the group and attached model.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_state(
    arena: *mut c_void,
    length: usize,
    index: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    out: *mut OpenIec61850ArenaServerControlState,
) -> i32 {
    boundary(|| {
        let s = unsafe { read(arena, length)? };
        s.external(out, 1)?;
        let control = s.runtime.control(index).ok_or(ARG)?;
        let mut info = OpenIec61850ArenaServerControlState::default();
        match control.state() {
            ControlState::Idle => {}
            ControlState::Selected { owner, .. } => {
                info.kind = 1;
                info.owner = owner.0;
            }
            ControlState::Scheduled { owner, .. } => {
                info.kind = 2;
                info.owner = owner.0;
            }
            ControlState::AwaitingTermination {
                owner,
                control_number,
            } => {
                info.kind = 3;
                info.owner = owner.0;
                info.control_number = u32::from(control_number);
            }
        }
        if let Some(wake) = control.wake_at() {
            info.has_wake = 1;
            info.wake_at = wake;
        }
        info.information_bytes = control
            .information(association.into())
            .map_or(0, |v| v.encoded.len());
        unsafe { out.write(info) };
        Ok(())
    })
}
/// Copy an original control's retained information without consuming it. SMALL writes required
/// only; no output for this generation returns INVALID_STATE. No cursor/acknowledgment is changed.
/// # Safety
/// Original exclusive group, output/required mutually disjoint and outside group/attached model.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_information(
    arena: *mut c_void,
    length: usize,
    index: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    output: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { read(arena, length)? };
        s.external(output, capacity)?;
        s.external(required, 1)?;
        if !separate(&[
            region(output, capacity).ok_or(ARG)?,
            region(required, 1).ok_or(ARG)?,
        ]) {
            return Err(ARG);
        }
        let view = s
            .runtime
            .control(index)
            .ok_or(ARG)?
            .information(association.into())
            .ok_or(STATE)?;
        if capacity < view.encoded.len() {
            unsafe { required.write(view.encoded.len()) };
            return Err(SMALL);
        }
        unsafe {
            ptr::copy_nonoverlapping(view.encoded.as_ptr(), output, view.encoded.len());
            required.write(view.encoded.len());
        };
        Ok(())
    })
}
/// Fairly inspect at most budget controls and admit one original-association report through the
/// actual active native server runner. Success sets index=SIZE_MAX when none is found. Failure
/// preserves output bytes and index, while the core fair cursor advances for subsequent retry.
/// Local admission does not prove remote receipt and never repeats actuation.
/// # Safety
/// Exclusive original group/server, writable index outside both/attached model. Application binds
/// this runner to the supplied authenticated connection generation. No concurrent I/O/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_queue_information(
    arena: *mut c_void,
    length: usize,
    server: *mut c_void,
    server_length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    budget: usize,
    index: *mut usize,
) -> i32 {
    boundary(|| {
        if !separate(&[
            region(arena.cast::<u8>(), length).ok_or(ARG)?,
            region(server.cast::<u8>(), server_length).ok_or(ARG)?,
            region(index, 1).ok_or(ARG)?,
        ]) {
            return Err(ARG);
        }
        let s = unsafe { read(arena, length)? };
        s.external(server.cast::<u8>(), server_length)?;
        s.external(index, 1)?;
        let server = unsafe { crate::arena_server::state(server, server_length) }.ok_or(STATE)?;
        if server.terminal != 0 {
            return Err(STATE);
        }
        let sent = s
            .runtime
            .queue_information_next::<core::convert::Infallible>(
                association.into(),
                budget,
                &mut server.runner,
            )
            .map_err(|_| STATE)?;
        unsafe { index.write(sent.unwrap_or(usize::MAX)) };
        Ok(())
    })
}
/// Apply original-generation disconnect policy across every installed control.
/// # Safety
/// Exclusive original live group, serialized with its model, callbacks and teardown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_disconnect(
    arena: *mut c_void,
    length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
) -> i32 {
    boundary(|| {
        unsafe { read(arena, length)? }
            .runtime
            .disconnect(association.into());
        Ok(())
    })
}
/// Administratively abandon all installed controls without callbacks, I/O, execution or scrubbing.
/// Deinitialize the separately owned target only after this call. No heap allocations are released.
/// # Safety
/// Exclusive original live region exactly once, with no retained callback/transport views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_group_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { read(arena, length)? };
        let initialized = Initialized {
            table: s.table,
            count: s.count,
        };
        unsafe {
            (*arena.cast::<Group>()).magic = 0;
            ptr::drop_in_place(arena.cast::<Group>());
        };
        drop(initialized);
        Ok(())
    })
}
