//! Owned C upload recovery; scalar copies and a bounded borrowed destination.
use super::super::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850Bytes,
    OpenIec61850IedClient, boundary, handle, ranges_overlap,
};
use openiec61850_mms::ied::files::UploadOutcome;

/// Last copied-source upload recovery; describes local admission, not remote disk writes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenIec61850UploadRecovery {
    /// Original ObtainFile invocation ID.
    pub invoke_id: u32,
    /// 1=in progress, 2=confirmed, 3=failed, 4=abandoned.
    pub outcome: u32,
    /// Original monotonic deadline; never extended by report delivery.
    pub deadline_ms: u64,
    /// Bytes admitted into local source response queues, not acknowledged storage bytes.
    pub bytes_supplied: u64,
    /// Immutable original source length.
    pub total_bytes: u64,
    /// One if an authorized source Open response was queued locally.
    pub source_opened: u8,
    /// One if source Close response was queued locally; delivery is not implied.
    pub source_close_queued: u8,
    /// One until confirmed final success; failure does not establish remote rollback.
    pub destination_uncertain: u8,
    /// Reserved, always zero.
    pub reserved: u8,
}
/// Copy last polling-upload recovery without allocation, I/O, cancellation or error clearing.
/// Available while pending and after completion/failure, until the next accepted upload.
/// Invalid/no-upload calls preserve output and stored metadata.
/// # Safety
/// Exclusive live client; writable aligned output disjoint from the client and borrowed buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_upload_recovery(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850UploadRecovery,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                core::mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                core::mem::size_of::<OpenIec61850UploadRecovery>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        let saved = client
            .upload_recovery
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let out = unsafe { handle(out)? };
        let state = saved.state;
        *out = OpenIec61850UploadRecovery {
            invoke_id: state.invoke_id,
            outcome: match state.outcome {
                UploadOutcome::InProgress => 1,
                UploadOutcome::Confirmed => 2,
                UploadOutcome::Failed => 3,
                UploadOutcome::Abandoned => 4,
            },
            deadline_ms: state.deadline_ms,
            bytes_supplied: state.bytes_supplied as u64,
            total_bytes: state.total_bytes as u64,
            source_opened: u8::from(state.source_opened),
            source_close_queued: u8::from(state.source_close_queued),
            destination_uncertain: u8::from(state.destination_uncertain),
            reserved: 0,
        };
        Ok(())
    })
}
/// Borrow the last polling-upload destination; at most 1024 UTF-8 bytes, no NUL terminator.
/// The view expires at the next accepted upload or client destruction. Copy before then.
/// No I/O or metadata/error mutation occurs; invalid/no-upload calls preserve output.
/// # Safety
/// Exclusive live client and writable aligned span output disjoint from retained buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_upload_destination(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850Bytes,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || ranges_overlap(
                client.cast(),
                core::mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                core::mem::size_of::<OpenIec61850Bytes>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let client = unsafe { handle(client)? };
        let saved = client
            .upload_recovery
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let out = unsafe { handle(out)? };
        *out = OpenIec61850Bytes {
            data: saved.destination.as_ptr(),
            length: saved.destination.len(),
        };
        Ok(())
    })
}
