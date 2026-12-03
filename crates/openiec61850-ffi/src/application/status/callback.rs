//! Owned Status callback route. User context/data remain application-owned.
use super::{
    OpenIec61850Bytes, OpenIec61850IedServer, OpenIec61850Model, OpenIec61850VmdStatus, boundary,
    handle, mem, parse_range,
};
use openiec61850_mms::services::StatusResponse;
use openiec61850_server::{
    fixed_model::{StatusRequestError, StatusRequestHandler, VmdStatus},
    report_control::AssociationId,
};
use std::ffi::c_void;

/// Inline Status request callback: current/output descriptors are valid during the call only.
/// Return 0 to keep current, 1 to use output, any other value to reject with local generic
/// class 4/code 0. Output begins as current. Replacement spans must remain readable until
/// enclosing poll/dispatch returns; they are copied immediately after callback return.
/// Both extended=false/true requests invoke it, after decoding and Read authorization.
/// Context must outlive replacement/removal/destruction; do not block, unwind or reenter.
pub type OpenIec61850StatusRequestCallback = Option<
    unsafe extern "C" fn(
        *mut c_void,
        u64,
        u8,
        *const OpenIec61850VmdStatus,
        *mut OpenIec61850VmdStatus,
    ) -> i32,
>;

struct Route {
    callback: unsafe extern "C" fn(
        *mut c_void,
        u64,
        u8,
        *const OpenIec61850VmdStatus,
        *mut OpenIec61850VmdStatus,
    ) -> i32,
    context: *mut c_void,
    target: *mut u8,
    extent: usize,
}
// SAFETY: the exported installation contract requires transferable callback/context state,
// exclusive access and no reentry. Target is checked only for aliasing, never dereferenced here.
unsafe impl Send for Route {}
impl StatusRequestHandler for Route {
    fn status_requested(
        &mut self,
        owner: AssociationId,
        extended: bool,
        current: StatusResponse<'_>,
    ) -> Result<Option<VmdStatus>, StatusRequestError> {
        let detail = current.local_detail;
        let descriptor = OpenIec61850VmdStatus {
            logical: u32::try_from(current.logical as i64).expect("logical enum"),
            physical: u32::try_from(current.physical as i64).expect("physical enum"),
            local_detail: OpenIec61850Bytes {
                data: detail.map_or(std::ptr::null(), |bits| bits.bytes.as_ptr()),
                length: detail.map_or(0, |bits| bits.bytes.len()),
            },
            unused_bits: detail.map_or(0, |bits| bits.unused_bits),
            has_local_detail: u8::from(detail.is_some()),
        };
        let mut output = descriptor;
        match unsafe {
            (self.callback)(
                self.context,
                owner.0,
                u8::from(extended),
                &raw const descriptor,
                &raw mut output,
            )
        } {
            0 => Ok(None),
            1 => {
                let parsed = unsafe { parse_range(self.target, self.extent, output) }
                    .map_err(|_| StatusRequestError::Rejected)?;
                Ok(Some(parsed))
            }
            _ => Err(StatusRequestError::Rejected),
        }
    }
}
fn route<T>(
    target: *mut T,
    callback: OpenIec61850StatusRequestCallback,
    context: *mut c_void,
) -> Option<Box<dyn StatusRequestHandler>> {
    callback.map(|callback| {
        Box::new(Route {
            callback,
            context,
            target: target.cast(),
            extent: mem::size_of::<T>(),
        }) as Box<dyn StatusRequestHandler>
    })
}

/// Install/replace a Status request handler on a standalone model; NULL callback removes it.
/// No callback or I/O during installation. Replacement output is admitted atomically before
/// response/state commit. A failed derivation preserves status and returns a correlated failure.
/// # Safety
/// Exclusive live model. Retained callback/context must be transferable between threads,
/// bounded, nonreentrant and live until replacement/removal/destruction. Never mutate current.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_model_status_request_handler(
    model: *mut OpenIec61850Model,
    callback: OpenIec61850StatusRequestCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        let target = unsafe { handle(model)? };
        target
            .model
            .set_status_request_handler(route(model, callback, context));
        Ok(())
    })
}
/// Install/replace or remove a live IED server Status request handler between poll calls.
/// NULL callback removes it; configured state and existing associations remain.
/// # Safety
/// Exclusive live server. Same callback/context transfer, lifetime and reentry contract as
/// openiec61850_model_status_request_handler. No callback or I/O during installation.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_server_status_request_handler(
    server: *mut OpenIec61850IedServer,
    callback: OpenIec61850StatusRequestCallback,
    context: *mut c_void,
) -> i32 {
    boundary(|| {
        let target = unsafe { handle(server)? };
        target
            .model_mut()
            .set_status_request_handler(route(server, callback, context));
        Ok(())
    })
}
