//! Stable copied observation failures, separate from the existing network-error ABI.
use crate::application::{
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE, OpenIec61850IedClient,
    boundary, copy_result, handle,
};
use openiec61850_mms::ied::scl_values::ProjectionDiagnostic;

/// Last SCL projection refusal. No field grants positive admission or permits command replay.
/// Cleared by a successful SCL begin; unrelated operations do not erase this separate diagnostic.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850SclProjectionDiagnostic {
    /// 1 admission, 2 initial ConfRev, 3 initial members, 4 repeated initial ConfRev,
    /// 5 member type/FCDA access, 6 final ConfRev, 7 final members, 8 repeated final ConfRev,
    /// 9 selected input compilation, 10/11 actual DatSet/RptID before types,
    /// 12/13 actual DatSet/RptID after types, 14/15 multicast root type/value before,
    /// 16/17 multicast root type/value after,18 repeated DataSet column type/array bounds.
    /// These match Rust ProjectionStage.
    pub stage: u32,
    /// Stable ProjectionReason: 1 argument,2 state,3 foreign client,4 revision mismatch,
    /// 5 member count,6 member mismatch,7 unsupported,8 schema mismatch,9 missing component,
    /// 10 ambiguous component,11 array cardinality/index,12 quota,13 peer access,
    /// 14 peer service,15 peer Reject,16 cancelled,17 deadline,18 transport,19 protocol,
    /// 20 report handler,21 internal invariant,22 RCB.DatSet mismatch,23 RCB.RptID mismatch,
    /// 24 multicast control identity mismatch,25 retired multicast source.
    pub reason: u32,
    /// Presence bits: 0 input,1 member,2 selection,3 expected revision,4 observed revision,
    /// 5 expected count,6 observed count,7 peer code,8 peer category,
    /// 9 expected name known,10 observed name known (bytes getter). Absent scalar fields are zero.
    pub present: u32,
    /// Zero-based selected input row when present.
    pub input: usize,
    /// Zero-based DataSet-output member when present.
    pub member: usize,
    /// Zero-based named-path/AlternateAccess step, interpreted according to stage.
    pub selection: usize,
    /// Expected ConfRev when present.
    pub expected_revision: u32,
    /// Successfully decoded observed ConfRev when present.
    pub observed_revision: u32,
    /// Expected membership/cardinality when present.
    pub expected_count: usize,
    /// Observed membership/cardinality when present.
    pub observed_count: usize,
    /// Correlated access/error/reject code when present.
    pub peer_code: i64,
    /// Correlated error class/rejected PDU category when present.
    pub peer_category: u32,
}
fn optional<T: Copy + Default>(value: Option<T>, bit: u32, present: &mut u32) -> T {
    value.map_or_else(T::default, |value| {
        *present |= 1 << bit;
        value
    })
}
impl From<&ProjectionDiagnostic> for OpenIec61850SclProjectionDiagnostic {
    fn from(value: &ProjectionDiagnostic) -> Self {
        let d = &value.detail;
        let mut present = 0;
        let mut info = Self {
            stage: value.stage as u32,
            reason: value.reason as u32,
            input: optional(d.input, 0, &mut present),
            member: optional(d.member, 1, &mut present),
            selection: optional(d.selection, 2, &mut present),
            expected_revision: optional(d.expected_revision, 3, &mut present),
            observed_revision: optional(d.observed_revision, 4, &mut present),
            expected_count: optional(d.expected_count, 5, &mut present),
            observed_count: optional(d.observed_count, 6, &mut present),
            peer_code: optional(d.peer_code, 7, &mut present),
            peer_category: optional(d.peer_category, 8, &mut present),
            present: 0,
        };
        info.present = present
            | (u32::from(d.expected_name_known) << 9)
            | (u32::from(d.observed_name_known) << 10);
        info
    }
}
/// Copy the last SCL projection diagnostic. No I/O. INVALID_STATE means no retained refusal;
/// failure preserves output. Read after a begin refusal or failed operation=27/28/29 completion.
/// Busy/unclaimed-result begin refusal preserves the earlier operation's diagnostic/result.
/// Existing ClientError/error_bytes still expose their original network-error contract.
/// # Safety
/// Exclusive live client; aligned writable output disjoint from all client-owned storage.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_scl_projection_diagnostic(
    client: *mut OpenIec61850IedClient,
    out: *mut OpenIec61850SclProjectionDiagnostic,
) -> i32 {
    boundary(|| {
        if out.is_null()
            || !out.is_aligned()
            || crate::ranges_overlap(
                client.cast(),
                std::mem::size_of::<OpenIec61850IedClient>(),
                out.cast(),
                std::mem::size_of::<OpenIec61850SclProjectionDiagnostic>(),
            )
        {
            return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT);
        }
        let value = unsafe { handle(client)? }
            .scl_projection_diagnostic
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        unsafe {
            out.write(value.into());
        }
        Ok(())
    })
}
/// Copy diagnostic bytes without NUL: field 0 static explanation, 1 expected name prefix,
/// 2 observed name prefix. Name prefixes are at most 129 bytes and may be non-UTF-8/truncated;
/// name presence bits distinguish unavailable from a decoded empty identity. INVALID_STATE
/// when no refusal; invalid field preserves outputs.
/// BUFFER_TOO_SMALL writes required only; no partial bytes are written. No I/O.
/// # Safety
/// Exclusive live client, mutually disjoint writable buffer/aligned required and client-owned
/// storage. NULL buffer is permitted only with zero capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_ied_client_scl_projection_diagnostic_bytes(
    client: *mut OpenIec61850IedClient,
    field: u32,
    buffer: *mut u8,
    capacity: usize,
    required: *mut usize,
) -> i32 {
    boundary(|| {
        let value = unsafe { handle(client)? }
            .scl_projection_diagnostic
            .as_ref()
            .ok_or(OPENIEC61850_STATUS_INVALID_STATE)?;
        let bytes = match field {
            0 => value.message.as_bytes(),
            1 => &value.detail.expected_name,
            2 => &value.detail.observed_name,
            _ => return Err(OPENIEC61850_STATUS_INVALID_ARGUMENT),
        };
        unsafe { copy_result(client, bytes, buffer, capacity, required) }
    })
}
