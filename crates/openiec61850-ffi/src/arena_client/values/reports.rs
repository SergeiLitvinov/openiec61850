//! Copied unsolicited MMS envelopes and native IEC report segments; no request retirement.
mod router;
mod stream;
use super::{
    BorrowedAccessResult, DataLimits, FAILED, Infallible, OPENIEC61850_STATUS_BUFFER_TOO_SMALL,
    OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OpenIec61850ArenaAccessResult, OpenIec61850ArenaListName, OpenIec61850ArenaListVariable,
    VariableAccessLimits, c_void, checkpoint, copy_value, describe, limits, mem, output, ptr,
    ranges_overlap, slice, state, valid_byte_range,
};
use openiec61850_mms::{
    caller_ied::report::{CallerIedReport, ReportClass},
    variable_access::{
        BorrowedVariableAccess, BorrowedVariableSpecification, ObjectName,
        information_report::{BorrowedInformationReport, InformationReportLimits},
    },
};
pub use router::*;
pub use stream::*;

const EMPTY_NAME: OpenIec61850ArenaListName = OpenIec61850ArenaListName {
    scope: 0,
    domain: ptr::null(),
    domain_length: 0,
    item: ptr::null(),
    item_length: 0,
};

/// One copied generic MMS InformationReport member.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaInformationMember {
    /// Exact explicit variable/selection; empty when the envelope uses a named list.
    pub variable: OpenIec61850ArenaListVariable,
    /// Value/access failure; invoke_id is zero because reports are unconfirmed.
    pub result: OpenIec61850ArenaAccessResult,
}

/// Generic InformationReport publication requirements; no outgoing invoke ID exists.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaInformationInfo {
    /// 1 explicit variables, 2 named variable list.
    pub variables_kind: u32,
    /// Copied named-list identity for kind 2; empty for kind 1.
    pub list_name: OpenIec61850ArenaListName,
    /// Complete result/member descriptor count.
    pub members: usize,
    /// Required combined names/selections/value byte storage.
    pub bytes: usize,
}

/// One included native IEC report member, in data-set order.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportMember {
    /// Actual data-set position from inclusion bits; not the packed output position.
    pub index: usize,
    /// Optional copied wire data reference, otherwise NULL.
    pub reference: *const u8,
    /// Reference octet count.
    pub reference_length: usize,
    /// 0 absent, 1 present reason; reference/reason presence also follows OptFlds.
    pub has_reason: u32,
    /// Six MSB-first reason bits, preserving the shared interpreter representation.
    pub reason: u32,
    /// Value or access failure; invoke_id is zero.
    pub result: OpenIec61850ArenaAccessResult,
}

/// Complete IEC segment metadata; no assembly or stream continuity is inferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportInfo {
    /// Configured RCB class: 1 unbuffered, 2 buffered; never inferred from sequence.
    pub class: u32,
    /// Presence mask: 1 sequence, 2 timestamp, 4 data set, 8 overflow,
    /// 16 entry ID, 32 configuration revision, 64 subsequence.
    pub presence: u32,
    /// Exact OptFlds bytes.
    pub options: [u8; 2],
    /// Copied RptID; NULL on capacity refusal.
    pub report_id: *const u8,
    /// RptID octets.
    pub report_id_length: usize,
    /// Optional copied data-set reference; NULL on refusal/absence.
    pub data_set: *const u8,
    /// Data-set reference octets.
    pub data_set_length: usize,
    /// Configured-width sequence, or zero when absent.
    pub sequence: u32,
    /// Six binary-time timestamp octets, zeroed when absent.
    pub timestamp: [u8; 6],
    /// Eight buffered entry-ID octets, zeroed when absent.
    pub entry_id: [u8; 8],
    /// Overflow flag 0/1 when present.
    pub buffer_overflow: u32,
    /// Configuration revision when present.
    pub configuration_revision: u32,
    /// Segment number when present.
    pub subsequence: u32,
    /// More-segments flag, 0/1.
    pub more_segments: u32,
    /// Complete data-set size from inclusion bits.
    pub data_set_members: usize,
    /// Required included-member descriptors.
    pub members: usize,
    /// Required combined text/reference/value byte storage.
    pub bytes: usize,
}

fn report_limits(maximum: usize, mut variables: VariableAccessLimits) -> InformationReportLimits {
    variables.max_items = VariableAccessLimits::default().max_items;
    InformationReportLimits {
        max_pdu_size: maximum,
        variables,
    }
}

fn planned_result(
    value: BorrowedAccessResult<'_>,
    bounds: DataLimits,
) -> Result<OpenIec61850ArenaAccessResult, i32> {
    let mut out = OpenIec61850ArenaAccessResult::default();
    match value {
        BorrowedAccessResult::Failure(e) => {
            out.failed = 1;
            out.access_error = e;
        }
        BorrowedAccessResult::Success(v) => out.value = describe(v, bounds).ok_or(FAILED)?,
    }
    Ok(out)
}

fn planned_name(name: ObjectName<'_>) -> OpenIec61850ArenaListName {
    let mut out = EMPTY_NAME;
    match name {
        ObjectName::VmdSpecific(item) => {
            out.scope = 1;
            out.item_length = item.len();
        }
        ObjectName::AssociationSpecific(item) => {
            out.scope = 3;
            out.item_length = item.len();
        }
        ObjectName::DomainSpecific { domain_id, item_id } => {
            out.scope = 2;
            out.domain_length = domain_id.len();
            out.item_length = item_id.len();
        }
    }
    out
}

fn planned_variable(
    v: BorrowedVariableSpecification<'_>,
    bounds: VariableAccessLimits,
) -> Result<OpenIec61850ArenaListVariable, i32> {
    Ok(OpenIec61850ArenaListVariable {
        name: planned_name(v.name),
        alternate_access: ptr::null(),
        alternate_access_length: v
            .alternate_access
            .map_or(Ok(0), |a| a.encoded_field_size(bounds))
            .map_err(|_| FAILED)?,
    })
}

fn name_bytes(name: OpenIec61850ArenaListName) -> Result<usize, i32> {
    name.domain_length
        .checked_add(name.item_length)
        .ok_or(FAILED)
}

fn plan_information(
    report: BorrowedInformationReport<'_>,
    bounds: VariableAccessLimits,
) -> Result<OpenIec61850ArenaInformationInfo, i32> {
    let mut info = OpenIec61850ArenaInformationInfo {
        variables_kind: 0,
        list_name: EMPTY_NAME,
        members: report.results.len(),
        bytes: 0,
    };
    match report.variables {
        BorrowedVariableAccess::VariableListName(name) => {
            info.variables_kind = 2;
            info.list_name = planned_name(name);
            info.bytes = name_bytes(info.list_name)?;
        }
        BorrowedVariableAccess::ListOfVariables(vars) => {
            info.variables_kind = 1;
            for v in vars.iter() {
                let v = planned_variable(v, bounds)?;
                info.bytes = info
                    .bytes
                    .checked_add(name_bytes(v.name)?)
                    .and_then(|n| n.checked_add(v.alternate_access_length))
                    .ok_or(FAILED)?;
            }
        }
    }
    for value in report.results.iter() {
        info.bytes = info
            .bytes
            .checked_add(planned_result(value, bounds.data)?.value.length)
            .ok_or(FAILED)?;
    }
    Ok(info)
}

fn valid_outputs<T, U>(
    arena: *const c_void,
    length: usize,
    members: *mut T,
    count: usize,
    bytes: *mut u8,
    capacity: usize,
    out: *mut U,
) -> bool {
    let Some(n) = count.checked_mul(mem::size_of::<T>()) else {
        return false;
    };
    output(arena, length, out)
        && valid_byte_range(members.cast(), n)
        && valid_byte_range(bytes, capacity)
        && (count == 0 || (members as usize).is_multiple_of(mem::align_of::<T>()))
        && !ranges_overlap(arena.cast(), length, members.cast(), n)
        && !ranges_overlap(arena.cast(), length, bytes, capacity)
        && !ranges_overlap(members.cast(), n, bytes, capacity)
        && !ranges_overlap(out.cast(), mem::size_of::<U>(), members.cast(), n)
        && !ranges_overlap(out.cast(), mem::size_of::<U>(), bytes, capacity)
}

unsafe fn copy_part(source: &[u8], bytes: *mut u8, offset: &mut usize) -> *const u8 {
    if source.is_empty() {
        return ptr::null();
    }
    let dest = unsafe { bytes.add(*offset) };
    unsafe {
        ptr::copy_nonoverlapping(source.as_ptr(), dest, source.len());
    }
    *offset += source.len();
    dest
}

unsafe fn copy_name(
    name: ObjectName<'_>,
    bytes: *mut u8,
    offset: &mut usize,
) -> OpenIec61850ArenaListName {
    let mut out = planned_name(name);
    let (domain, item) = match name {
        ObjectName::DomainSpecific { domain_id, item_id } => (domain_id, item_id),
        ObjectName::VmdSpecific(item) | ObjectName::AssociationSpecific(item) => (&[][..], item),
    };
    out.domain = unsafe { copy_part(domain, bytes, offset) };
    out.item = unsafe { copy_part(item, bytes, offset) };
    out
}

unsafe fn copy_result(
    value: BorrowedAccessResult<'_>,
    bounds: DataLimits,
    bytes: *mut u8,
    offset: &mut usize,
) -> Result<OpenIec61850ArenaAccessResult, i32> {
    let mut result = planned_result(value, bounds)?;
    if let BorrowedAccessResult::Success(v) = value {
        let n = result.value.length;
        if n != 0 {
            let dest = unsafe { bytes.add(*offset) };
            copy_value(v, bounds, unsafe { slice::from_raw_parts_mut(dest, n) })
                .map_err(|()| FAILED)?;
            result.value.bytes = dest;
            *offset += n;
        }
    }
    Ok(result)
}

unsafe fn copy_information(
    report: BorrowedInformationReport<'_>,
    bounds: VariableAccessLimits,
    members: *mut OpenIec61850ArenaInformationMember,
    bytes: *mut u8,
    info: &mut OpenIec61850ArenaInformationInfo,
) -> Result<(), i32> {
    let mut offset = 0;
    let mut variables = match report.variables {
        BorrowedVariableAccess::VariableListName(name) => {
            info.list_name = unsafe { copy_name(name, bytes, &mut offset) };
            None
        }
        BorrowedVariableAccess::ListOfVariables(vars) => Some(vars.iter()),
    };
    for (index, result) in report.results.iter().enumerate() {
        let mut variable = OpenIec61850ArenaListVariable {
            name: EMPTY_NAME,
            alternate_access: ptr::null(),
            alternate_access_length: 0,
        };
        if let Some(v) = variables.as_mut().and_then(Iterator::next) {
            variable = planned_variable(v, bounds)?;
            variable.name = unsafe { copy_name(v.name, bytes, &mut offset) };
            if let Some(access) = v.alternate_access {
                let dest = unsafe { bytes.add(offset) };
                access
                    .encode_field_into(bounds, unsafe {
                        slice::from_raw_parts_mut(dest, variable.alternate_access_length)
                    })
                    .map_err(|_| FAILED)?;
                variable.alternate_access = dest;
                offset += variable.alternate_access_length;
            }
        }
        let result = unsafe { copy_result(result, bounds.data, bytes, &mut offset) }?;
        unsafe {
            members
                .add(index)
                .write(OpenIec61850ArenaInformationMember { variable, result });
        }
    }
    Ok(())
}

/// Copy one complete unsolicited InformationReport, with explicit variable identities or
/// a named-list identity and typed values. No pending request is retired or renewed.
/// # Safety
/// Initialized exclusive arena; writable metadata/member/byte extents are aligned as
/// required, mutually disjoint and disjoint from the arena. Zero capacities permit NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_information_report(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    members: *mut OpenIec61850ArenaInformationMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaInformationInfo,
) -> i32 {
    if !valid_outputs(
        arena,
        length,
        members,
        member_capacity,
        bytes,
        byte_capacity,
        out,
    ) {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = report_limits(s.maximum_pdu, limits(s));
    let Ok(report) = s.runner.accept_information_report::<Infallible>(bounds) else {
        return FAILED;
    };
    let mut info = match plan_information(report, bounds.variables) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if info.members > member_capacity || info.bytes > byte_capacity {
        unsafe {
            out.write(info);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if unsafe { copy_information(report, bounds.variables, members, bytes, &mut info) }.is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(info);
    }
    0
}

fn plan_ied(
    report: &CallerIedReport<'_>,
    bounds: DataLimits,
) -> Result<OpenIec61850ArenaReportInfo, i32> {
    let mut info = OpenIec61850ArenaReportInfo {
        class: if report.class == ReportClass::Buffered {
            2
        } else {
            1
        },
        presence: 0,
        options: report.options(),
        report_id: ptr::null(),
        report_id_length: report.report_id.len(),
        data_set: ptr::null(),
        data_set_length: report.data_set.map_or(0, str::len),
        sequence: u32::from(report.sequence.unwrap_or(0)),
        timestamp: report.timestamp.unwrap_or([0; 6]),
        entry_id: report.entry_id.unwrap_or([0; 8]),
        buffer_overflow: u32::from(report.buffer_overflow.unwrap_or(false)),
        configuration_revision: report.configuration_revision.unwrap_or(0),
        subsequence: u32::from(report.subsequence.unwrap_or(0)),
        more_segments: u32::from(report.more_segments),
        data_set_members: report.member_count,
        members: report.members().len(),
        bytes: 0,
    };
    for (bit, present) in [
        report.sequence.is_some(),
        report.timestamp.is_some(),
        report.data_set.is_some(),
        report.buffer_overflow.is_some(),
        report.entry_id.is_some(),
        report.configuration_revision.is_some(),
        report.subsequence.is_some(),
    ]
    .into_iter()
    .enumerate()
    {
        if present {
            info.presence |= 1 << bit;
        }
    }
    info.bytes = info
        .report_id_length
        .checked_add(info.data_set_length)
        .ok_or(FAILED)?;
    for member in report.members() {
        info.bytes = info
            .bytes
            .checked_add(member.reference.map_or(0, str::len))
            .and_then(|n| n.checked_add(planned_result(member.value, bounds).ok()?.value.length))
            .ok_or(FAILED)?;
    }
    Ok(info)
}

unsafe fn copy_ied(
    report: &CallerIedReport<'_>,
    bounds: DataLimits,
    members: *mut OpenIec61850ArenaReportMember,
    bytes: *mut u8,
    info: &mut OpenIec61850ArenaReportInfo,
) -> Result<(), i32> {
    let mut offset = 0;
    info.report_id = unsafe { copy_part(report.report_id.as_bytes(), bytes, &mut offset) };
    if let Some(data_set) = report.data_set {
        info.data_set = unsafe { copy_part(data_set.as_bytes(), bytes, &mut offset) };
    }
    for (index, member) in report.members().enumerate() {
        let reference = if let Some(value) = member.reference {
            unsafe { copy_part(value.as_bytes(), bytes, &mut offset) }
        } else {
            ptr::null()
        };
        let result = unsafe { copy_result(member.value, bounds, bytes, &mut offset) }?;
        unsafe {
            members.add(index).write(OpenIec61850ArenaReportMember {
                index: member.index,
                reference,
                reference_length: member.reference.map_or(0, str::len),
                has_reason: u32::from(member.reason.is_some()),
                reason: u32::from(member.reason.unwrap_or(0)),
                result,
            });
        }
    }
    Ok(())
}

/// Copy one validated IEC report segment using explicitly configured RCB class (1 URCB,
/// 2 BRCB) and data-set size bound. No assembly, stream binding or continuity is inferred.
/// No pending request is retired; capacity refusal changes only required metadata.
/// # Safety
/// Initialized exclusive arena; writable extents are aligned as required, mutually
/// disjoint and disjoint from the arena. Zero capacities permit NULL.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_take_ied_report(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    class: u32,
    max_members: usize,
    members: *mut OpenIec61850ArenaReportMember,
    member_capacity: usize,
    bytes: *mut u8,
    byte_capacity: usize,
    out: *mut OpenIec61850ArenaReportInfo,
) -> i32 {
    let class = match class {
        1 => ReportClass::Unbuffered,
        2 => ReportClass::Buffered,
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    if max_members == 0
        || !valid_outputs(
            arena,
            length,
            members,
            member_capacity,
            bytes,
            byte_capacity,
            out,
        )
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    if !s.awaiting_data {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let bounds = report_limits(s.maximum_pdu, limits(s));
    let Ok(raw) = s.runner.accept_information_report::<Infallible>(bounds) else {
        return FAILED;
    };
    let Ok(report) = CallerIedReport::decode(raw, class, max_members) else {
        return FAILED;
    };
    let mut info = match plan_ied(&report, bounds.variables.data) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if info.members > member_capacity || info.bytes > byte_capacity {
        unsafe {
            out.write(info);
        }
        return OPENIEC61850_STATUS_BUFFER_TOO_SMALL;
    }
    if unsafe { copy_ied(&report, bounds.variables.data, members, bytes, &mut info) }.is_err() {
        s.terminal = FAILED;
        return FAILED;
    }
    s.awaiting_data = false;
    unsafe {
        out.write(info);
    }
    0
}
