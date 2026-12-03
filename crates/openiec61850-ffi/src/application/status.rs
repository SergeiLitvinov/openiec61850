//! Explicit VMD status configuration shared by standalone models and live IED servers.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OpenIec61850Bytes, OpenIec61850IedServer,
    OpenIec61850Model, boundary, handle, mem, ranges_overlap,
};
use crate::{OPENIEC61850_STATUS_RESOURCE_LIMIT, valid_byte_range};
use openiec61850_mms::BitString;
use openiec61850_mms::services::{
    LogicalStatus, PhysicalStatus, StatusResponse, measure_status_response,
};
use openiec61850_server::fixed_model::VmdStatus;

/// Application-owned MMS Status snapshot. Setting it does not change authorization or health policy.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850VmdStatus {
    /// 0=state changes allowed, 1=not allowed, 2=limited services, 3=support services.
    pub logical: u32,
    /// 0=operational, 1=partially operational, 2=inoperable, 3=needs commissioning.
    pub physical: u32,
    /// Optional copied BIT STRING contents, at most 256 bytes. Empty permits NULL.
    pub local_detail: OpenIec61850Bytes,
    /// 0..7; padding must be zero, and empty detail requires zero.
    pub unused_bits: u8,
    /// Exactly 0 or 1. If zero, detail length and unused_bits must be zero.
    pub has_local_detail: u8,
}
unsafe fn parse<T>(target: *mut T, config: OpenIec61850VmdStatus) -> Result<VmdStatus, i32> {
    if target.is_null() || !target.is_aligned() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    unsafe { parse_range(target.cast(), mem::size_of::<T>(), config) }
}
unsafe fn parse_range(
    target: *mut u8,
    extent: usize,
    config: OpenIec61850VmdStatus,
) -> Result<VmdStatus, i32> {
    if config.has_local_detail > 1
        || (config.has_local_detail == 0
            && (config.local_detail.length != 0 || config.unused_bits != 0))
        || ranges_overlap(
            target.cast(),
            extent,
            config.local_detail.data,
            config.local_detail.length,
        )
    {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let logical = match config.logical {
        0 => LogicalStatus::StateChangesAllowed,
        1 => LogicalStatus::NoStateChangesAllowed,
        2 => LogicalStatus::LimitedServicesPermitted,
        3 => LogicalStatus::SupportServicesAllowed,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    };
    let physical = match config.physical {
        0 => PhysicalStatus::Operational,
        1 => PhysicalStatus::PartiallyOperational,
        2 => PhysicalStatus::Inoperable,
        3 => PhysicalStatus::NeedsCommissioning,
        _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
    };
    let raw = config.local_detail;
    if raw.length > 256 || !valid_byte_range(raw.data, raw.length) {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    let local_detail = if config.has_local_detail == 1 {
        let bytes = if raw.length == 0 {
            &[]
        } else {
            // The caller guarantees the validated extent is readable for this invocation.
            unsafe { std::slice::from_raw_parts(raw.data, raw.length) }
        };
        measure_status_response(
            0,
            StatusResponse {
                logical,
                physical,
                local_detail: Some(BitString {
                    unused_bits: config.unused_bits,
                    bytes,
                }),
            },
        )
        .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)?;
        let mut detail = Vec::new();
        detail
            .try_reserve_exact(raw.length)
            .map_err(|_| OPENIEC61850_STATUS_RESOURCE_LIMIT)?;
        detail.extend_from_slice(bytes);
        Some((config.unused_bits, detail))
    } else {
        None
    };
    Ok(VmdStatus {
        logical,
        physical,
        local_detail,
    })
}

/// Atomically configure MMS Status; copies detail, preserves prior state and result bytes on failure.
/// No callbacks or I/O. Defaults: logical/physical 0, no detail. Without a request handler,
/// both derivation values return this snapshot; status does not change access policy.
/// Returns RESOURCE_LIMIT if detail storage cannot be reserved.
/// # Safety
/// Exclusive live standalone model and initialized readable detail disjoint from its opaque
/// handle. No concurrent access or callback reentry; input is needed only during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_set_vmd_status(
    model: *mut OpenIec61850Model,
    config: OpenIec61850VmdStatus,
) -> i32 {
    boundary(|| {
        let parsed = unsafe { parse(model, config)? };
        let model = unsafe { handle(model)? };
        model
            .model
            .set_owned_status(parsed)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
    })
}

/// Configure the live IED server's MMS Status between poll turns, including after first poll.
/// Same copied snapshot, bounds and defaults as openiec61850_model_set_vmd_status.
/// Existing associations see the next configured snapshot; their advertisement is unchanged.
/// # Safety
/// Exclusive live server and initialized readable detail disjoint from its opaque handle.
/// No concurrent poll/access or callback reentry. No callbacks or I/O during this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_set_vmd_status(
    server: *mut OpenIec61850IedServer,
    config: OpenIec61850VmdStatus,
) -> i32 {
    boundary(|| {
        let parsed = unsafe { parse(server, config)? };
        let server = unsafe { handle(server)? };
        server
            .model_mut()
            .set_owned_status(parsed)
            .map_err(|_| OPENIEC61850_STATUS_INVALID_ARGUMENT)
    })
}

mod callback;
#[cfg(test)]
mod tests;
pub use callback::*;
