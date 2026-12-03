//! Trusted local private-edit operations over the original bound SGCB; no raw process writes.
use super::{
    ARG, OpenIec61850ArenaServerRcbAssociation, STATE, State, boundary, c_void, current, ptr,
    region, separate, state,
};
use crate::{
    OPENIEC61850_STATUS_BUFFER_TOO_SMALL as SMALL, OpenIec61850Bytes, OpenIec61850SclEngineering,
};
/// Copied runtime selection/ownership; no private or committed value pointer escapes.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaSclSettingState {
    /// Configured committed groups.
    pub groups: u32,
    /// Current process-active group, one based.
    pub active_group: u32,
    /// Original SG/SE pair count.
    pub settings: usize,
    /// Zero when no live private edit, otherwise one-based group.
    pub edit_group: u32,
    /// Exact original private owner/generation, zero when absent.
    pub owner: OpenIec61850ArenaServerRcbAssociation,
    /// Exclusive private edit deadline, zero when absent.
    pub deadline: u64,
}
fn outputs(
    s: &State,
    p: *mut c_void,
    n: usize,
    out: *const u8,
    bytes: usize,
    required: *mut usize,
) -> Result<(), i32> {
    let regions = [
        region(p.cast::<u8>(), n).ok_or(ARG)?,
        region(core::ptr::without_provenance::<u8>(s.model), s.model_length).ok_or(ARG)?,
        region(out, bytes).ok_or(ARG)?,
        region(required, 1).ok_or(ARG)?,
    ];
    if !separate(&regions) {
        return Err(ARG);
    }
    Ok(())
}
/// Inspect original SGCB state at the supplied monotonic instant; no edit is created/expired.
/// # Safety
/// Original exclusive runtime/live model; aligned writable out outside both complete regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_state(
    p: *mut c_void,
    n: usize,
    now: u64,
    out: *mut OpenIec61850ArenaSclSettingState,
) -> i32 {
    boundary(|| {
        let s = unsafe { current(p, n)? };
        let regions = [
            region(p.cast::<u8>(), n).ok_or(ARG)?,
            region(core::ptr::without_provenance::<u8>(s.model), s.model_length).ok_or(ARG)?,
            region(out, 1).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let core = s.runtime.core();
        let edit = core.current_edit(now);
        let result = OpenIec61850ArenaSclSettingState {
            groups: u32::from(core.state().group_count()),
            active_group: u32::from(core.state().active_group()),
            settings: s.runtime.core().committed(1).ok_or(STATE)?.len(),
            edit_group: edit.map_or(0, |e| u32::from(e.group)),
            owner: edit.map_or(
                OpenIec61850ArenaServerRcbAssociation {
                    id: 0,
                    generation: 0,
                },
                |e| OpenIec61850ArenaServerRcbAssociation {
                    id: e.owner.id,
                    generation: e.owner.generation,
                },
            ),
            deadline: edit.map_or(0, |e| e.deadline),
        };
        unsafe {
            out.write(result);
        }
        Ok(())
    })
}
/// Trusted local commands: 1 select private group,2 confirm edit,3 retire exact association,
/// 4 expire at now. Group is one-based only for select; other commands require zero. These use
/// original owner/generation/deadline/type/commit rules and change no process-active SG/ActSG/
/// LActTm, physical outputs or event/history. Activation/MMS publication remain separate APIs.
/// # Safety
/// Original exclusive runtime/live model; trusted actual association/generation and monotonic
/// time. Serialize all operations; no driver/callback or policy is inferred from source metadata.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_command(
    p: *mut c_void,
    n: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    kind: u32,
    group: u32,
) -> i32 {
    boundary(|| {
        if !(1..=4).contains(&kind) || (kind != 1 && group != 0) {
            return Err(ARG);
        }
        let s = unsafe { current(p, n)? };
        let core = s.runtime.core_mut();
        match kind {
            1 => core
                .select_edit(owner.into(), u16::try_from(group).map_err(|_| ARG)?, now)
                .map_err(|_| STATE)?,
            2 => core.confirm_edit(owner.into(), now).map_err(|_| STATE)?,
            3 => {
                core.disconnect(owner.into());
            }
            4 => {
                core.expire(now);
            }
            _ => return Err(ARG),
        }
        Ok(())
    })
}
/// Replace one complete private SE value using the original exact live edit owner/schema/quota.
/// Failure preserves committed/private values; no active-model or event publication is implicit.
/// # Safety
/// Original exclusive runtime/live model; immutable complete Data BER outside both owners.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_write(
    p: *mut c_void,
    n: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    index: usize,
    value: OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        let s = unsafe { current(p, n)? };
        let regions = [
            region(p.cast::<u8>(), n).ok_or(ARG)?,
            region(core::ptr::without_provenance::<u8>(s.model), s.model_length).ok_or(ARG)?,
            region(value.data, value.length).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let data = if value.length == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(value.data, value.length) }
        };
        s.runtime
            .core_mut()
            .write(owner.into(), index, data, now)
            .map_err(|_| STATE)
    })
}
/// Copy committed cell (group 1..N) or exact live owner's private cell (group 0), no pointers.
/// This is a trusted local inspection API, not peer Read authorization. SMALL writes required
/// only; all other failures preserve outputs. Caller supplies actual owner/generation for SE.
/// # Safety
/// Original exclusive runtime/live model, writable output/required mutually disjoint and outside
/// both complete regions; serialized. No source-derived access permission is implied.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_value(
    p: *mut c_void,
    n: usize,
    owner: OpenIec61850ArenaServerRcbAssociation,
    now: u64,
    group: u32,
    index: usize,
    out: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let s = unsafe { current(p, n)? };
        outputs(s, p, n, out, capacity, required)?;
        let committed = if group == 0 {
            None
        } else {
            Some(
                s.runtime
                    .core()
                    .committed(u16::try_from(group).map_err(|_| ARG)?)
                    .ok_or(STATE)?,
            )
        };
        let value = if let Some(view) = committed.as_ref() {
            view.encoded(index).ok_or(STATE)?
        } else {
            s.runtime
                .core()
                .read_edit(owner.into(), index, now)
                .ok_or(STATE)?
        };
        if capacity < value.len() {
            unsafe {
                required.write(value.len());
            }
            return Err(SMALL);
        }
        if !value.is_empty() {
            unsafe {
                ptr::copy_nonoverlapping(value.as_ptr(), out, value.len());
            }
        }
        unsafe {
            required.write(value.len());
        }
        Ok(())
    })
}
/// Check original model address/version and optional exact active declaration source graph.
/// Only explicit declaration publication changes that proof; edits/activation do not.
/// This grants no activation authority.
/// # Safety
/// Original runtime/live model plus optional original live graph, disjoint/serialized.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_check(
    p: *mut c_void,
    n: usize,
    model: *mut c_void,
    model_length: usize,
    graph: *const OpenIec61850SclEngineering,
) -> i32 {
    boundary(|| {
        let s = unsafe { state(p, n)? };
        if s.model != model.addr() || s.model_length != model_length {
            return Err(STATE);
        }
        let regions = [
            region(p.cast::<u8>(), n).ok_or(ARG)?,
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(graph, usize::from(!graph.is_null())).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        if !graph.is_null()
            && !unsafe {
                crate::source_identity::matches(graph, s.declarations.origin(s.origin.as_ref()))?
            }
        {
            return Err(STATE);
        }
        unsafe {
            current(p, n)?;
        }
        Ok(())
    })
}
