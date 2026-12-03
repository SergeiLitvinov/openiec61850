//! Polling, explicit completion, retained information and teardown.
use super::dispatch::{Handler, valid_policy};
use super::{
    ARG, BorrowedDataValues, BorrowedVariables, CommandTermination, Control, ControlState,
    OpenIec61850ArenaServerControlPolicy, OpenIec61850ArenaServerControlState,
    OpenIec61850ArenaServerRcbAssociation, SMALL, STATE, boundary, c_void, failure, ptr, read,
    region, separate,
};
/// Execute due work/expire selection through the same retained operation; no request replay.
/// # Safety
/// Original live disjoint exclusive endpoint/model; same callback contract as handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_poll(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
    policy: OpenIec61850ArenaServerControlPolicy,
    now: u64,
) -> i32 {
    boundary(|| {
        valid_policy(policy)?;
        if policy.operate.is_none() {
            return Err(ARG);
        }
        let s = unsafe { read(arena, length)? };
        s.owner(model, model_length)?;
        s.clock(now)?;
        let mut handler = Handler {
            policy,
            value: s.callback_value,
        };
        unsafe {
            crate::arena_server::model::with_model(model, model_length, |m| {
                s.service
                    .poll(m, policy.association.into(), now, &mut handler)
                    .map_err(|e| failure(&e))
                    .map(|_| ())
            })
        }?
    })
}
/// Finish an enhanced command; success=0/1, cause=0 for success. No physical feedback is inferred.
/// Explicit feedback/report/log transactions remain separate application operations.
/// # Safety
/// Original live disjoint exclusive endpoint/model. Exact original association/control number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_complete(
    arena: *mut c_void,
    length: usize,
    model: *mut c_void,
    model_length: usize,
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
        unsafe {
            crate::arena_server::model::with_model_mut(model, model_length, |m, candidates| {
                s.service
                    .complete(
                        m,
                        association.into(),
                        number,
                        if success == 1 {
                            CommandTermination::Success
                        } else {
                            CommandTermination::Failure {
                                additional_cause: cause,
                            }
                        },
                        BorrowedVariables::from_names(&[]),
                        BorrowedDataValues::from_slice(&[]),
                        candidates,
                    )
                    .map_err(|e| failure(&e))
            })
        }?
    })
}
/// Copy lifecycle and pending output size for the supplied original connection generation.
/// A wake at zero with has_wake set requests an immediate poll for deferred output.
/// # Safety
/// Live exclusive region and aligned writable out outside endpoint and attached model.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_state(
    arena: *mut c_void,
    length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    out: *mut OpenIec61850ArenaServerControlState,
) -> i32 {
    boundary(|| {
        let s = unsafe { read(arena, length)? };
        s.external(out, 1)?;
        let mut info = OpenIec61850ArenaServerControlState::default();
        match s.service.state() {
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
        if let Some(wake) = s.service.wake_at() {
            info.has_wake = 1;
            info.wake_at = wake;
        }
        info.information_bytes = s
            .service
            .information(association.into())
            .map_or(0, |v| v.encoded.len());
        unsafe { out.write(info) };
        Ok(())
    })
}
/// Copy retained information without consuming it. SMALL writes required only; other failure
/// preserves outputs. No pending output for this generation returns INVALID_STATE.
/// # Safety
/// Original live endpoint, writable buffer/required mutually disjoint and outside attached model.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_information(
    arena: *mut c_void,
    length: usize,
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
        let view = s.service.information(association.into()).ok_or(STATE)?;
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
/// Admit retained information into an original active native server runner. Backpressure preserves
/// exact bytes and original core token; success releases output without repeating any actuator.
/// This proves local queue admission only. No pending output returns OK with queued=0.
/// # Safety
/// Original exclusive endpoint/server, queued outside both and attached model; application binds
/// this actual server to the supplied authenticated association generation. No concurrent I/O/reentry.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_queue_information(
    arena: *mut c_void,
    length: usize,
    server: *mut c_void,
    server_length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
    queued: *mut u32,
) -> i32 {
    boundary(|| {
        if !separate(&[
            region(arena.cast::<u8>(), length).ok_or(ARG)?,
            region(server.cast::<u8>(), server_length).ok_or(ARG)?,
            region(queued, 1).ok_or(ARG)?,
        ]) {
            return Err(ARG);
        }
        let s = unsafe { read(arena, length)? };
        s.external(server.cast::<u8>(), server_length)?;
        s.external(queued, 1)?;
        let server = unsafe { crate::arena_server::state(server, server_length) }.ok_or(STATE)?;
        if server.terminal != 0 {
            return Err(STATE);
        }
        let sent = s
            .service
            .queue_information::<core::convert::Infallible>(association.into(), &mut server.runner)
            .map_err(|_| STATE)?;
        unsafe { queued.write(u32::from(sent)) };
        Ok(())
    })
}
/// Apply original disconnect policy, including discard of undeliverable output. Retained scheduled
/// work (when configured) still requires polling with its original generation.
/// # Safety
/// Exclusive original live endpoint; serialize with model/service use and destruction.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_disconnect(
    arena: *mut c_void,
    length: usize,
    association: OpenIec61850ArenaServerRcbAssociation,
) -> i32 {
    boundary(|| {
        unsafe { read(arena, length)? }
            .service
            .disconnect(association.into());
        Ok(())
    })
}
/// Administratively abandon this endpoint without executing work or sending information.
/// Does not deinitialize its separately owned target model or scrub retained bytes.
/// # Safety
/// Exclusive original live region exactly once; no retained callback/transport views.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_control_deinit(
    arena: *mut c_void,
    length: usize,
) -> i32 {
    boundary(|| {
        unsafe { read(arena, length)? };
        unsafe {
            (*arena.cast::<Control>()).magic = 0;
            ptr::drop_in_place(arena.cast::<Control>());
        };
        Ok(())
    })
}
