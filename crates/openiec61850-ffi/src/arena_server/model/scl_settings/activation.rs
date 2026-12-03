//! Scoped original prepared process transaction over source-sized caller candidate storage.
use super::{ARG, STATE, boundary, c_void, current, model_state, region, separate, type_limits};
use crate::OpenIec61850Bytes;
use core::{mem::MaybeUninit, ptr, slice};
use openiec61850_mms::{
    data::DataLimits,
    server::{CallerMmsWriteBuffer, CallerMmsWriteLimits, setting_group::CallerSettingValues},
};
#[derive(Clone, Copy)]
pub(super) struct Storage {
    pub buffers: *mut MaybeUninit<CallerMmsWriteBuffer<'static>>,
    pub bytes: *mut u8,
    pub values: *mut OpenIec61850Bytes,
    pub count: usize,
    pub capacity: usize,
    pub encoded: *mut u8,
}
pub(super) struct Frame {
    buffers: *mut MaybeUninit<CallerMmsWriteBuffer<'static>>,
    values: *mut OpenIec61850Bytes,
    count: usize,
}
impl Drop for Frame {
    fn drop(&mut self) {
        // Buffers borrow only this same fixed arena. No retained reference survives the call,
        // including application refusal/unwind; byte scratch remains explicitly disposable.
        unsafe {
            ptr::write_bytes(self.buffers, 0, self.count);
            ptr::write_bytes(self.values, 0, self.count - 2);
        }
    }
}
pub(super) unsafe fn prepare(storage: Storage) -> Frame {
    for i in 0..storage.count {
        let bytes = unsafe {
            slice::from_raw_parts_mut(storage.bytes.add(i * storage.capacity), storage.capacity)
        };
        unsafe {
            storage
                .buffers
                .add(i)
                .write(MaybeUninit::new(CallerMmsWriteBuffer::new(bytes)));
        }
    }
    Frame {
        buffers: storage.buffers,
        values: storage.values,
        count: storage.count,
    }
}
pub(super) unsafe fn strategy(
    storage: Storage,
) -> openiec61850_mms::server::setting_group::CallerSettingCandidateActivation<'static, 'static> {
    openiec61850_mms::server::setting_group::CallerSettingCandidateActivation {
        candidates: unsafe {
            slice::from_raw_parts_mut(
                storage.buffers.cast::<CallerMmsWriteBuffer<'static>>(),
                storage.count,
            )
        },
        encoded_values: unsafe {
            slice::from_raw_parts_mut(storage.encoded, storage.count * storage.capacity)
        },
    }
}
pub(super) struct Handler {
    pub callback: OpenIec61850ArenaSettingActivate,
    pub context: *mut c_void,
    pub values: *mut OpenIec61850Bytes,
    pub capacity: usize,
}
impl openiec61850_mms::server::setting_group::CallerSettingGroupHandler for Handler {
    type Error = u16;
    fn activate(&mut self, group: u16, values: CallerSettingValues<'_, '_, '_>) -> Result<(), u16> {
        let Some(callback) = self.callback else {
            return Err(u16::MAX);
        };
        if values.len() > self.capacity {
            return Err(u16::MAX);
        }
        for i in 0..values.len() {
            let Some(value) = values.encoded(i) else {
                return Err(u16::MAX);
            };
            unsafe {
                self.values.add(i).write(OpenIec61850Bytes {
                    data: value.as_ptr(),
                    length: value.len(),
                });
            }
        }
        match unsafe { callback(self.context, u32::from(group), self.values, values.len()) } {
            0 => Ok(()),
            error => Err(error),
        }
    }
}
/// Temporary physical activation callback. Zero accepts; nonzero refuses before model commit.
/// Complete committed Data spans borrow original settings and are read-only for this call only.
/// Refusal must preserve physical state; no callback reentry or owner relocation/destruction.
pub type OpenIec61850ArenaSettingActivate =
    Option<unsafe extern "C" fn(*mut c_void, u32, *const OpenIec61850Bytes, usize) -> u16>;
/// Activate one original committed group and atomically publish SG/ActSG/LActTm in its model.
/// Complete model/schema/candidate/work admission precedes the required physical callback.
/// Runtime-sized candidates use the queried settings arena. No heap, array bound, I/O, event
/// or history publication is inferred. This is a trusted local operation, not MMS authorization.
/// # Safety
/// Original exclusive settings/live model, serialized; UTC is exactly eight readable bytes.
/// UTC/context lie outside both complete owner regions. Callback context is valid/exclusive,
/// never retained, and callback respects the immutable transient views and refusal contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_scl_setting_activate(
    arena: *mut c_void,
    length: usize,
    group: u32,
    now: u64,
    utc: OpenIec61850Bytes,
    handler: OpenIec61850ArenaSettingActivate,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        let s = unsafe { current(arena, length)? };
        let handler = handler.ok_or(ARG)?;
        let group = u16::try_from(group).map_err(|_| ARG)?;
        if utc.length != 8 {
            return Err(ARG);
        }
        let regions = [
            region(arena.cast::<u8>(), length).ok_or(ARG)?,
            region(core::ptr::without_provenance::<u8>(s.model), s.model_length).ok_or(ARG)?,
            region(utc.data, utc.length).ok_or(ARG)?,
            region(context.cast::<u8>(), usize::from(!context.is_null())).ok_or(ARG)?,
        ];
        if !separate(&regions) {
            return Err(ARG);
        }
        let utc: [u8; 8] = unsafe { slice::from_raw_parts(utc.data, 8) }
            .try_into()
            .map_err(|_| ARG)?;
        let model = unsafe { model_state(s.model as *mut c_void, s.model_length) }.ok_or(STATE)?;
        let types = type_limits(model.config);
        let limits = CallerMmsWriteLimits {
            data: DataLimits {
                max_encoded_size: model.config.maximum_value_bytes,
                max_value_octets: model.config.maximum_value_bytes,
                max_depth: model.config.maximum_depth,
                max_values: model.config.maximum_nodes,
            },
            max_candidate_bytes: s.activation.capacity,
            max_projection_work: model.config.maximum_work,
            ..CallerMmsWriteLimits::default()
        };
        let _guard = unsafe { prepare(s.activation) };
        let strategy = unsafe { strategy(s.activation) };
        let mut admit = Handler {
            callback: Some(handler),
            context,
            values: s.activation.values,
            capacity: s.activation.count - 2,
        };
        s.runtime
            .activate_in_model_with_candidates(
                &mut model.model,
                group,
                now,
                utc,
                types,
                limits,
                strategy.candidates,
                strategy.encoded_values,
                &mut admit,
            )
            .map_err(|_| STATE)
    })
}
