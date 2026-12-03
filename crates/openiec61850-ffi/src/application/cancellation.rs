//! Separately owned, thread-safe cancellation: never alias the mutable client from another thread.
use super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OpenIec61850IedClient, boundary, handle, output,
};
use openiec61850_platform::CancellationToken;
use std::sync::Arc;
/// Owns a shared, permanent cancellation flag. Request may run concurrently with client operations.
pub struct OpenIec61850Cancellation {
    token: Arc<CancellationToken>,
}
pub(crate) unsafe fn shared(
    token: *const OpenIec61850Cancellation,
) -> Result<Arc<CancellationToken>, i32> {
    if token.is_null() {
        return Ok(Arc::default());
    }
    if !token.is_aligned() {
        return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
    }
    Ok(unsafe { &*token }.token.clone())
}
/// Create an uncancelled token. Failure leaves out untouched.
/// # Safety
/// Writable aligned out pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_cancellation_create(
    out: *mut *mut OpenIec61850Cancellation,
) -> i32 {
    boundary(|| unsafe {
        output(
            out,
            OpenIec61850Cancellation {
                token: Arc::default(),
            },
        )
    })
}
/// Install a shared token for subsequent client operations, including file/control/discovery.
/// Pass null to install a fresh uncancelled token. This never restores a failed association.
/// The client owns a reference: the token handle may be destroyed after installation.
/// # Safety
/// Exclusive live client; token is null or a live distinct handle, not concurrently destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_cancellation(
    client: *mut OpenIec61850IedClient,
    token: *const OpenIec61850Cancellation,
) -> i32 {
    boundary(|| {
        let shared = unsafe { shared(token)? };
        unsafe { handle(client)? }.cancellation = shared;
        Ok(())
    })
}
/// Permanently request cancellation. Idempotent and callable from another thread.
/// Does not send a remote MMS Cancel or undo an operation already delivered.
/// # Safety
/// Shared live token handle, which must not be destroyed until all callers return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_cancellation_request(
    token: *const OpenIec61850Cancellation,
) -> i32 {
    boundary(|| {
        if token.is_null() || !token.is_aligned() {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        unsafe { &*token }.token.cancel();
        Ok(())
    })
}
/// Release this handle; clients retain their independent references. Null allowed.
/// # Safety
/// Unique live handle, no concurrent requests or installations using this handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_cancellation_destroy(token: *mut OpenIec61850Cancellation) {
    if !token.is_null() {
        drop(unsafe { Box::from_raw(token) });
    }
}
