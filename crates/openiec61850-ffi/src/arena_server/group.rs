//! Thin server ABI adapter to the shared native membership/region engine and original poll.
use super::{
    OpenIec61850ArenaServerEvent, OpenIec61850ArenaServerIo, OpenIec61850ArenaServerLayout,
};
use crate::arena_poll_group as shared;
use core::ffi::c_void;
use openiec61850_platform::AdmissionLimits;
mod types;
pub use types::*;
const ROLE: shared::Role = shared::Role::Server;
fn status(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    crate::abi_support::boundary(f)
}
impl From<OpenIec61850ArenaServerGroupConfig> for shared::Config {
    fn from(c: OpenIec61850ArenaServerGroupConfig) -> Self {
        Self {
            abi_version: c.abi_version,
            capacity: c.capacity,
            limits: c.limits(),
            deadline_ms: c.deadline_ms,
        }
    }
}
impl From<OpenIec61850ArenaServerGroupMember> for shared::Member {
    fn from(m: OpenIec61850ArenaServerGroupMember) -> Self {
        Self {
            arena: m.arena,
            length: m.length,
            context_bytes: m.context_bytes,
            buffered_octets: m.buffered_octets,
            io: crate::OpenIec61850ArenaClientIo {
                context: m.io.context,
                receive: m.io.receive,
                transmit: m.io.transmit,
            },
        }
    }
}
impl From<shared::Member> for OpenIec61850ArenaServerGroupMember {
    fn from(m: shared::Member) -> Self {
        Self {
            arena: m.arena,
            length: m.length,
            context_bytes: m.context_bytes,
            buffered_octets: m.buffered_octets,
            io: OpenIec61850ArenaServerIo {
                context: m.io.context,
                receive: m.io.receive,
                transmit: m.io.transmit,
            },
        }
    }
}
impl From<OpenIec61850ArenaServerGroupToken> for shared::Token {
    fn from(t: OpenIec61850ArenaServerGroupToken) -> Self {
        Self {
            owner: t.owner,
            slot: t.slot,
            generation: t.generation,
        }
    }
}
impl From<shared::Token> for OpenIec61850ArenaServerGroupToken {
    fn from(t: shared::Token) -> Self {
        Self {
            owner: t.owner,
            slot: t.slot,
            generation: t.generation,
        }
    }
}
/// Query caller group storage without allocation or I/O. Failed output is unchanged.
/// # Safety
/// Writable aligned layout output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_layout(
    config: OpenIec61850ArenaServerGroupConfig,
    out: *mut OpenIec61850ArenaServerLayout,
) -> i32 {
    status(|| {
        shared::out_region(out)?;
        let value =
            shared::layout(config.into()).ok_or(crate::OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        unsafe {
            out.write(OpenIec61850ArenaServerLayout {
                bytes: value.bytes,
                alignment: value.alignment,
            });
        };
        Ok(())
    })
}
/// Initialize an empty group in exclusive stable initialized caller storage.
/// # Safety
/// Writable aligned region of queried size, retained until successful deinit.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_init(
    pointer: *mut c_void,
    length: usize,
    config: OpenIec61850ArenaServerGroupConfig,
) -> i32 {
    status(|| unsafe { shared::init(pointer, length, config.into(), ROLE) })
}
/// Admit an original live server/driver. Descriptor is copied; pointed owners stay retained.
/// Budget refusal preserves existing owners and output. Does not start, reconnect or replay.
/// # Safety
/// Exclusive initialized group/arena/complete mutable context, all mutually disjoint;
/// writable aligned output outside every owner, serialized non-reentrant callbacks.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_attach(
    pointer: *mut c_void,
    length: usize,
    member: OpenIec61850ArenaServerGroupMember,
    now_ms: u64,
    out: *mut OpenIec61850ArenaServerGroupToken,
) -> i32 {
    status(|| {
        let output = shared::out_region(out)?;
        let value =
            unsafe { shared::attach(pointer, length, ROLE, member.into(), now_ms, output) }?;
        unsafe { out.write(value.into()) };
        Ok(())
    })
}
/// Try one nonblocking accept into a fresh, unpolled server arena and its driver context.
/// Group quotas, owner regions, slot generation and deadlines are checked before the callback.
/// Callback receives member.io.context: return 1 with the accepted stream installed, 0 for
/// would-block, any other value for failure. On 0 or failure the driver retains cleanup.
/// Success writes the new token; would-block writes a zero token. Errors preserve output.
/// After acceptance the group borrows the driver until detach; the caller closes the stream.
/// # Safety
/// Same exclusive regions as group_attach. The callback may modify only the driver's resources,
/// must return promptly and must not reenter the group or access its arenas or output.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_accept(
    pointer: *mut c_void,
    length: usize,
    member: OpenIec61850ArenaServerGroupMember,
    now_ms: u64,
    accept: Option<unsafe extern "C" fn(*mut c_void) -> i32>,
    out: *mut OpenIec61850ArenaServerGroupToken,
) -> i32 {
    status(|| {
        let accept = accept.ok_or(crate::OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let output = shared::out_region(out)?;
        let admitted = unsafe {
            shared::attach_when(pointer, length, ROLE, member.into(), now_ms, output, || {
                let server = super::state(member.arena, member.length)
                    .ok_or(crate::OPENIEC61850_STATUS_INVALID_STATE)?;
                if server.have_clock || server.runner.phase() != super::MmsPhase::Starting {
                    return Err(crate::OPENIEC61850_STATUS_INVALID_STATE);
                }
                if now_ms >= server.deadline {
                    return Err(crate::OPENIEC61850_STATUS_OPERATION_FAILED);
                }
                match accept(member.io.context) {
                    0 => Ok(false),
                    1 => Ok(true),
                    _ => Err(crate::OPENIEC61850_STATUS_OPERATION_FAILED),
                }
            })
        }?;
        unsafe { out.write(admitted.map(Into::into).unwrap_or_default()) };
        Ok(())
    })
}
/// Bind an application association ID and generation to the original server before first poll.
/// Common IED dispatch requires this pair until server deinit, including after group transfer.
/// Repeating the same binding is idempotent. Resident peers cannot share the numeric ID
/// because association-specific named lists use that ID. Retire service owners and clear
/// their lists before recycling IDs; coordinate ID allocation across groups sharing services.
/// # Safety
/// Exclusive live group and original disjoint owners. Serialize calls against polling and teardown.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_bind_association(
    pointer: *mut c_void,
    length: usize,
    token: OpenIec61850ArenaServerGroupToken,
    association: crate::OpenIec61850ArenaServerRcbAssociation,
) -> i32 {
    status(|| {
        let member =
            unsafe { shared::service_member(pointer, length, token.into(), association.id) }?;
        let server = unsafe { super::state(member.arena, member.length) }
            .ok_or(crate::OPENIEC61850_STATUS_INVALID_STATE)?;
        let identity = (association.id, association.generation);
        if server.service_owner == Some(identity) {
            return Ok(());
        }
        if server.service_owner.is_some()
            || server.have_clock
            || server.finished
            || server.terminal != 0
        {
            return Err(crate::OPENIEC61850_STATUS_INVALID_STATE);
        }
        server.service_owner = Some(identity);
        Ok(())
    })
}
/// Resolve a current group/slot incarnation without I/O or service authorization.
/// # Safety
/// Exclusive live group and unchanged initialized owners; output outside every owner region.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_member(
    pointer: *mut c_void,
    length: usize,
    token: OpenIec61850ArenaServerGroupToken,
    out: *mut OpenIec61850ArenaServerGroupMember,
) -> i32 {
    unsafe { member_operation(pointer, length, token, out, false) }
}
/// Return original owners and release local admission without closing/retiring anything.
/// Original operations, response data and uncertain outcomes remain in the returned arena.
/// # Safety
/// Same group/output exclusivity as group_member; explicit original-owner cleanup after detach.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_detach(
    pointer: *mut c_void,
    length: usize,
    token: OpenIec61850ArenaServerGroupToken,
    out: *mut OpenIec61850ArenaServerGroupMember,
) -> i32 {
    unsafe { member_operation(pointer, length, token, out, true) }
}
unsafe fn member_operation(
    pointer: *mut c_void,
    length: usize,
    token: OpenIec61850ArenaServerGroupToken,
    out: *mut OpenIec61850ArenaServerGroupMember,
    detach: bool,
) -> i32 {
    status(|| {
        let output = shared::out_region(out)?;
        let value = unsafe { shared::member(pointer, length, ROLE, token.into(), output, detach) }?;
        unsafe { out.write(value.into()) };
        Ok(())
    })
}
/// One fair turn through the original server_poll. Valid member failures are carried in
/// member_status/event while the group call returns OK. Group stop writes failure_kind;
/// invalid arguments preserve output. Original retained DATA/decisions remain explicit.
/// # Safety
/// Exclusive group and original arenas/complete mutable contexts, disjoint writable output,
/// serialized promptly returning callbacks without reentry or retained transient pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_poll(
    pointer: *mut c_void,
    length: usize,
    now_ms: u64,
    cancelled: u32,
    out: *mut OpenIec61850ArenaServerGroupEvent,
) -> i32 {
    status(|| {
        let output = shared::out_region(out)?;
        let value = unsafe {
            shared::poll(pointer, length, ROLE, now_ms, cancelled, output, |m| {
                let mut event = OpenIec61850ArenaServerEvent::default();
                let io = OpenIec61850ArenaServerIo {
                    context: m.io.context,
                    receive: m.io.receive,
                    transmit: m.io.transmit,
                };
                let code = super::openiec61850_arena_server_poll(
                    m.arena,
                    m.length,
                    io,
                    now_ms,
                    0,
                    &raw mut event,
                );
                let running =
                    code == 0 && !(matches!(event.phase, 7..=9) && event.transmit_idle != 0);
                (code, event, running)
            })
        }?;
        let stop = value.stop;
        let result = OpenIec61850ArenaServerGroupEvent {
            has_connection: u32::from(value.token.is_some()),
            token: value
                .token
                .map_or_else(OpenIec61850ArenaServerGroupToken::default, Into::into),
            member_status: value.member_status,
            event: value.event,
            failure_kind: stop.map_or(0, |s| shared::stop_status(s).1),
        };
        unsafe { out.write(result) };
        stop.map_or(Ok(()), |s| Err(shared::stop_status(s).0))
    })
}
/// Copy coherent local owner/phase/declared-buffer accounting without I/O or a clock observation.
/// # Safety
/// Exclusive live group and attached owners; writable aligned output outside every owner.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_info(
    pointer: *mut c_void,
    length: usize,
    out: *mut OpenIec61850ArenaServerGroupInfo,
) -> i32 {
    status(|| {
        let output = shared::out_region(out)?;
        let value = unsafe { shared::info(pointer, length, ROLE, output) }?;
        unsafe {
            out.write(OpenIec61850ArenaServerGroupInfo {
                connections: value.usage.connections,
                handshakes: value.usage.handshakes,
                buffered_octets: value.usage.buffered_octets,
                eligible: value.eligible,
                capacity: value.capacity,
                failure_kind: value.failure_kind,
            });
        };
        Ok(())
    })
}
/// Deinitialize only an empty group. Every original owner requires explicit detach first.
/// # Safety
/// Exclusive initialized group; no concurrent calls or retained group borrows.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_group_deinit(
    pointer: *mut c_void,
    length: usize,
) -> i32 {
    status(|| unsafe { shared::deinit(pointer, length, ROLE) })
}
