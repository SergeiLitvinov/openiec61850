//! Pointer-free GOOSE engineering for hosted projection and freestanding use.
use super::{ARGUMENT, OK, STATE, frame, retained, valid_byte_range, view};
use crate::{OpenIec61850Bytes, OpenIec61850GoosePublishFrame};
use core::{ffi::c_void, mem};

/// Pointer-free GOOSE frame engineering. Use field initializers when transferring a plan
/// between targets. The source MAC is supplied by the application.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850GooseFramePlan {
    /// Destination and source Ethernet addresses.
    pub destination: [u8; 6],
    /// Explicit source MAC.
    pub source: [u8; 6],
    /// Ethernet APPID.
    pub app_id: u16,
    /// Original GSEControl ConfRev.
    pub configuration_revision: u32,
    /// Exactly 0 or 1.
    pub has_vlan: u8,
    /// VLAN priority.
    pub vlan_priority: u8,
    /// VLAN drop-eligible flag.
    pub vlan_drop_eligible: u8,
    /// VLAN identifier.
    pub vlan_id: u16,
    /// Exactly 0 or 1.
    pub has_goose_id: u8,
    /// Byte lengths in order: control reference, DataSet reference, goID.
    pub reference_lengths: [u16; 3],
    /// Original control reference bytes.
    pub control_block_reference: [u8; 256],
    /// Original DataSet reference bytes.
    pub data_set: [u8; 256],
    /// Original goID bytes.
    pub goose_id: [u8; 256],
}

fn span(bytes: &[u8]) -> OpenIec61850Bytes {
    OpenIec61850Bytes {
        data: bytes.as_ptr(),
        length: bytes.len(),
    }
}

impl OpenIec61850GooseFramePlan {
    fn frame(&self) -> Result<OpenIec61850GoosePublishFrame, i32> {
        let [control, set, id] = self.reference_lengths.map(usize::from);
        let control = self
            .control_block_reference
            .get(..control)
            .ok_or(ARGUMENT)?;
        let set = self.data_set.get(..set).ok_or(ARGUMENT)?;
        let id = self.goose_id.get(..id).ok_or(ARGUMENT)?;
        if [control, set]
            .into_iter()
            .chain((self.has_goose_id == 1).then_some(id))
            .any(|value| value.is_empty() || !value.is_ascii())
        {
            return Err(crate::OPENIEC61850_STATUS_MALFORMED_INPUT);
        }
        let descriptor = OpenIec61850GoosePublishFrame {
            destination: self.destination,
            source: self.source,
            app_id: self.app_id,
            has_vlan: self.has_vlan,
            vlan_priority: self.vlan_priority,
            vlan_drop_eligible: self.vlan_drop_eligible,
            vlan_id: self.vlan_id,
            control_block_reference: span(control),
            data_set: span(set),
            goose_id: span(id),
            has_goose_id: self.has_goose_id,
            timestamp: [0; 8],
            data_entry_count: 0,
            all_data: span(&[]),
        };
        frame::validate_link(&descriptor)?;
        Ok(descriptor)
    }
}

fn valid<T>(value: *const T) -> bool {
    value.is_aligned() && valid_byte_range(value.cast(), mem::size_of::<T>())
}

/// Build a frame descriptor borrowing the plan's stable reference bytes. The descriptor supplies
/// identity for a retained publisher and starts with empty payload fields.
/// # Safety
/// Live aligned plan and disjoint aligned writable result. The caller keeps the plan alive and
/// unchanged for every use of the borrowed descriptor.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_frame_plan_view(
    plan: *const OpenIec61850GooseFramePlan,
    out: *mut OpenIec61850GoosePublishFrame,
) -> i32 {
    if !valid(plan)
        || !valid(out)
        || super::ranges_overlap(
            plan.cast(),
            mem::size_of::<OpenIec61850GooseFramePlan>(),
            out.cast(),
            mem::size_of::<OpenIec61850GoosePublishFrame>(),
        )
    {
        return ARGUMENT;
    }
    match unsafe { &*plan }.frame() {
        Ok(frame) => {
            unsafe { out.write(frame) };
            OK
        }
        Err(status) => status,
    }
}

/// Pin a plan's identity in a retained publisher using the bound-frame extent. ConfRev must
/// equal the initialized publisher revision. The plan can be released after binding.
/// # Safety
/// Live initialized exclusive retained arena and disjoint immutable aligned plan. The arena
/// must stay at its original address and extent. Serialize access to both objects.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_goose_arena_bind_frame_plan(
    arena: *mut c_void,
    length: usize,
    plan: *const OpenIec61850GooseFramePlan,
) -> i32 {
    if !valid(plan)
        || super::ranges_overlap(
            plan.cast(),
            mem::size_of::<OpenIec61850GooseFramePlan>(),
            arena.cast(),
            length,
        )
    {
        return ARGUMENT;
    }
    let plan = unsafe { &*plan };
    match unsafe { view(arena, length) } {
        Ok(state) if state.magic == retained::MAGIC => (),
        Ok(_) => return STATE,
        Err(status) => return status,
    }
    if unsafe { retained::payloads(arena) }.revision != plan.configuration_revision {
        return STATE;
    }
    match plan.frame() {
        Ok(frame) => unsafe { super::openiec61850_goose_arena_bind_frame(arena, length, frame) },
        Err(status) => status,
    }
}

#[cfg(feature = "hosted")]
mod engineering;
#[cfg(feature = "hosted")]
pub use engineering::*;
