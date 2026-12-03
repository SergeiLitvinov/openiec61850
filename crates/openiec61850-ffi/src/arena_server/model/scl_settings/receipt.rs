use super::{ARG, STATE, boundary, c_void, region, separate, state};
use crate::arena_server::control_group::validate_publication_owner;

/// Local observation of an installed control group and one setting endpoint.
/// Initialize all fields to zero before first use. Never reuse model namespaces.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct OpenIec61850ArenaServiceReceipt {
    /// Original model address.
    pub model: usize,
    /// Original control group address.
    pub controls: usize,
    /// Original setting endpoint address.
    pub settings: usize,
    /// Model publication namespace.
    pub namespace: u64,
    /// Last observed published generation.
    pub generation: u64,
}

/// Capture or refresh the receipt at the caller's expected published generation.
/// Failure preserves the previous receipt. Same-generation retries are idempotent.
/// # Safety
/// Supply three live, exclusive initialized arenas and one initialized, writable receipt.
/// Keep their storage disjoint and serialize calls with publication and deinitialization.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_service_receipt_refresh(
    model: *mut c_void,
    model_length: usize,
    controls: *mut c_void,
    controls_length: usize,
    settings: *mut c_void,
    settings_length: usize,
    expected_generation: u64,
    receipt: *mut OpenIec61850ArenaServiceReceipt,
) -> i32 {
    boundary(|| {
        if !separate(&[
            region(model.cast::<u8>(), model_length).ok_or(ARG)?,
            region(controls.cast::<u8>(), controls_length).ok_or(ARG)?,
            region(settings.cast::<u8>(), settings_length).ok_or(ARG)?,
            region(receipt, 1).ok_or(ARG)?,
        ]) {
            return Err(ARG);
        }
        let setting = unsafe { state(settings, settings_length)? };
        if setting.model != model.addr() || setting.model_length != model_length {
            return Err(STATE);
        }
        let version = setting.version;
        unsafe { validate_publication_owner(controls, controls_length, model, model_length)? };
        if version.generation != expected_generation
            || unsafe {
                super::super::with_model(
                    model,
                    model_length,
                    openiec61850_mms::server::CallerMmsModel::version,
                )
            }? != Some(version)
        {
            return Err(STATE);
        }
        let next = OpenIec61850ArenaServiceReceipt {
            model: model.addr(),
            controls: controls.addr(),
            settings: settings.addr(),
            namespace: version.namespace,
            generation: version.generation,
        };
        let old = unsafe { receipt.read() };
        if old != OpenIec61850ArenaServiceReceipt::default()
            && (old.generation == 0
                || old.generation > next.generation
                || old
                    != (OpenIec61850ArenaServiceReceipt {
                        generation: old.generation,
                        ..next
                    }))
        {
            return Err(STATE);
        }
        unsafe { receipt.write(next) };
        Ok(())
    })
}
