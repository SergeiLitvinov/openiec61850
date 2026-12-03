//! Copy complete logical events into the original retained history.
use super::{
    ARGUMENT, CallerReportMember, EMPTY, OpenIec61850ArenaBrcbHistoryRef, OpenIec61850Bytes,
    RESOURCE, STATE, limits, mem, output, ranges_overlap, slice, state, valid_byte_range,
};
use openiec61850_mms::{
    caller_ied::report::{CallerIedReport, CallerIedReportHeader, ReportClass},
    variable_access::information_report::decode_information_report_borrowed,
};
/// Copied identity of one committed logical event, never a transport receipt.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OpenIec61850ArenaBrcbEntry {
    /// Eight opaque big-endian bytes used by EntryID replay.
    pub entry_id: [u8; 8],
}
/// Copy a complete unsegmented BR InformationReport into fixed original history. Source member
/// values/references/metadata are copied and never fetched from the process model on replay.
/// The runtime supplies the next unique EntryID and uses the explicit six-byte event time.
/// Capture is permitted while disconnected/disabled; it does not consume a sampling cause.
/// Malformed input, incompatible retained engineering or capacity refusal leaves old records,
/// control state and result unchanged. Whole-record capacity eviction occurs only on success.
/// # Safety
/// Original exclusive region, readable complete report and six-byte time outside it; writable
/// result outside the region and both input spans. No input pointer survives the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_brcb_history_capture(
    region: OpenIec61850ArenaBrcbHistoryRef,
    encoded: OpenIec61850Bytes,
    time: OpenIec61850Bytes,
    result: *mut OpenIec61850ArenaBrcbEntry,
) -> i32 {
    if !output(region.arena, region.length, result)
        || time.length != 6
        || !valid_byte_range(encoded.data, encoded.length)
        || !valid_byte_range(time.data, time.length)
        || ranges_overlap(
            region.arena.cast(),
            region.length,
            encoded.data,
            encoded.length,
        )
        || ranges_overlap(region.arena.cast(), region.length, time.data, time.length)
        || ranges_overlap(
            result.cast(),
            mem::size_of::<OpenIec61850ArenaBrcbEntry>(),
            encoded.data,
            encoded.length,
        )
        || ranges_overlap(
            result.cast(),
            mem::size_of::<OpenIec61850ArenaBrcbEntry>(),
            time.data,
            time.length,
        )
    {
        return ARGUMENT;
    }
    let Some(s) = (unsafe { state(region) }) else {
        return STATE;
    };
    if encoded.length == 0 || encoded.length > s.config.maximum_record_bytes {
        return ARGUMENT;
    }
    let Some(limits) = limits(s.config) else {
        return STATE;
    };
    let encoded = unsafe { slice::from_raw_parts(encoded.data, encoded.length) };
    let time: &[u8; 6] = unsafe { &*time.data.cast() };
    let report = decode_information_report_borrowed(encoded, limits.report)
        .ok()
        .and_then(|r| {
            CallerIedReport::decode(r, ReportClass::Buffered, limits.maximum_members).ok()
        });
    let Some(report) = report else {
        return crate::OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    if report.more_segments || report.subsequence.is_some_and(|n| n != 0) {
        return crate::OPENIEC61850_STATUS_MALFORMED_INPUT;
    }
    // These ephemeral slices are reconstructed over disjoint arena scratch. No borrowed external
    // member survives; entries are reset before return, including every append refusal.
    let base = region.arena.cast::<u8>();
    let members = unsafe {
        slice::from_raw_parts_mut(
            region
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
    let mut count = 0;
    for member in report.members() {
        members[count] = member;
        count += 1;
    }
    let header = CallerIedReportHeader {
        report_id: report.report_id,
        class: report.class,
        options: report.options(),
        sequence: report.sequence,
        timestamp: report.timestamp.as_ref(),
        data_set: report.data_set,
        buffer_overflow: report.buffer_overflow,
        entry_id: report.entry_id.as_ref(),
        configuration_revision: report.configuration_revision,
        subsequence: report.subsequence,
        more_segments: report.more_segments,
        member_count: report.member_count,
    };
    let captured = s.runtime.append(header, time, &members[..count], inclusion);
    members.fill(EMPTY);
    match captured {
        Ok(entry_id) => {
            unsafe {
                result.write(OpenIec61850ArenaBrcbEntry { entry_id });
            }
            0
        }
        Err(_) => RESOURCE,
    }
}
