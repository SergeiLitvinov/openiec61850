//! Shared runtime replay -> actual original server queue -> cursor commit.
use super::{
    ARGUMENT, CallerReportMember, EMPTY, OpenIec61850ArenaBrcbHistoryRef, OpenIec61850Bytes,
    RESOURCE, STATE, c_void, limits, output, ranges_overlap, slice, state, valid_byte_range,
};
use crate::OpenIec61850ArenaServerRcbAssociation;
use openiec61850_mms::caller_ied::rcb::ReportOptions;
use openiec61850_mms::server::CallerBrcbHistoryError;
/// Copied local admission result. Local queue acceptance does not prove peer reception.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbDelivery {
    /// Zero when no retained work exists, one when a segment entered the original lower queue.
    pub present: u32,
    /// Complete admitted MMS report size, zero for idle.
    pub bytes: usize,
    /// Original logical EntryID, common to every segment; zero for idle.
    pub entry_id: [u8; 8],
    /// Original event time, common to every segment; zero for idle.
    pub time: [u8; 6],
    /// Zero/one more segments of the same logical report, zero for idle.
    pub more_segments: u32,
}
/// Admit at most one retained segment to the original associated server's lower queue and only
/// then advance the original history cursor. Empty work succeeds with present=0. Pressure,
/// saved confirmed reply, wrong owner or insufficient framed PDU budget preserves cursor and result.
/// RESOURCE_LIMIT indicates that a member cannot fit even in an empty transport queue.
/// Effective OptFlds use the high octet then low octet of options; obtain them from the original
/// RCB. Report engineering/source ownership and destination mapping remain application duties.
/// No I/O, callbacks, allocation or current process reads occur. Failed attempts may change
/// private scratch; retry through this function rather than advancing a separate cursor.
/// # Safety
/// Two original live exclusive disjoint stable regions; writable result outside both. Original
/// trusted association/generation, serialized calls and no callback reentry.
/// # Panics
/// Only if private exclusive original-history admission/commit invariants contradict each other.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_queue_brcb_history(
    server: *mut c_void,
    server_length: usize,
    now_ms: u64,
    history: OpenIec61850ArenaBrcbHistoryRef,
    association: OpenIec61850ArenaServerRcbAssociation,
    options: u16,
    result: *mut OpenIec61850ArenaBrcbDelivery,
) -> i32 {
    if !valid_byte_range(server.cast(), server_length)
        || !valid_byte_range(history.arena.cast(), history.length)
        || ranges_overlap(
            server.cast(),
            server_length,
            history.arena.cast(),
            history.length,
        )
        || !output(server, server_length, result)
        || !output(history.arena, history.length, result)
        || ReportOptions::from_wire(options.to_be_bytes()).is_err()
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(history) }) else {
        return STATE;
    };
    let mut maximum = 0;
    let status = unsafe {
        super::super::openiec61850_arena_server_framed_transmit_limit(
            server,
            server_length,
            &raw mut maximum,
        )
    };
    if status != 0 {
        return status;
    }
    let Some(mut limits) = limits(s.config) else {
        return STATE;
    };
    limits.report.max_pdu_size = limits.report.max_pdu_size.min(maximum);
    let base = history.arena.cast::<u8>();
    let members = unsafe {
        slice::from_raw_parts_mut(
            history
                .arena
                .byte_add(s.members_offset)
                .cast::<CallerReportMember<'_>>(),
            limits.maximum_members,
        )
    };
    let inclusion = unsafe {
        slice::from_raw_parts_mut(
            base.add(s.inclusion_offset),
            limits.maximum_members.div_ceil(8),
        )
    };
    let bytes = unsafe {
        slice::from_raw_parts_mut(base.add(s.output_offset), s.config.maximum_record_bytes)
    };
    let delivery = s.runtime.prepare_delivery(
        association.into(),
        options.to_be_bytes(),
        members,
        inclusion,
        limits,
        bytes,
    );
    members.fill(EMPTY);
    let receipt = match delivery {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            unsafe {
                result.write(OpenIec61850ArenaBrcbDelivery::default());
            }
            return 0;
        }
        Err(CallerBrcbHistoryError::Capacity) => return RESOURCE,
        Err(_) => return STATE,
    };
    let status = unsafe {
        super::super::openiec61850_arena_server_queue_report(
            server,
            server_length,
            now_ms,
            OpenIec61850Bytes {
                data: bytes.as_ptr(),
                length: receipt.length,
            },
            s.config.encoding,
        )
    };
    if status != 0 {
        return status;
    }
    // Exclusive runtime ownership and no intervening append/purge/control preserve this receipt.
    s.runtime
        .commit_delivery(receipt)
        .expect("original locally admitted history receipt");
    unsafe {
        result.write(OpenIec61850ArenaBrcbDelivery {
            present: 1,
            bytes: receipt.length,
            entry_id: receipt.entry_id,
            time: receipt.time,
            more_segments: u32::from(receipt.more_segments),
        });
    }
    0
}
