//! Class-qualified passive RCB Read, distinct from ordinary FC references and subscription ownership.
use super::super::text::Text;
use super::{
    BorrowedMmsRequest, BorrowedReadRequest, BorrowedVariableAccess, BorrowedVariableSpecification,
    BorrowedVariables, CallerRcbReference, Infallible, OPENIEC61850_STATUS_INVALID_ARGUMENT as ARG,
    OPENIEC61850_STATUS_INVALID_STATE as STATE, OpenIec61850ArenaIdentifier, ReportClass, c_void,
    limits, state,
};
use openiec61850_mms::caller_ied::rcb::{
    BrcbAttribute as B, CallerRcbAttribute as A, UrcbAttribute as U,
};

/// Explicit domain/LN/RCB address for passive RP/BR attribute access.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaRcbAddress {
    /// 1 URCB (RP), 2 BRCB (BR); never treated as an ordinary data FC.
    pub report_class: u32,
    /// Conservative MMS identifier, at most 64 bytes; input is copied during admission.
    pub domain: OpenIec61850ArenaIdentifier,
    /// Conservative logical-node identifier.
    pub logical_node: OpenIec61850ArenaIdentifier,
    /// Conservative RCB instance identifier.
    pub instance: OpenIec61850ArenaIdentifier,
}
fn attribute(class: ReportClass, n: u32) -> Option<A> {
    if class == ReportClass::Buffered {
        let buffered = match n {
            8 => Some(B::SequenceNumber),
            12 => Some(B::EntryId),
            13 => Some(B::TimeOfEntry),
            14 => Some(B::PurgeBuffer),
            15 => Some(B::ReservationTime),
            16 => Some(B::Owner),
            _ => None,
        };
        if let Some(a) = buffered {
            return Some(A::Buffered(a));
        }
        if n == 3 {
            return None;
        }
    }
    let common = match n {
        1 => U::ReportId,
        2 => U::ReportEnabled,
        3 => U::Reserved,
        4 => U::DataSet,
        5 => U::ConfigurationRevision,
        6 => U::OptionalFields,
        7 => U::BufferTime,
        8 => U::SequenceNumber,
        9 => U::TriggerOptions,
        10 => U::IntegrityPeriod,
        11 => U::GeneralInterrogation,
        _ => return None,
    };
    Some(match class {
        ReportClass::Unbuffered => A::Unbuffered(common),
        ReportClass::Buffered => A::Buffered(B::Common(common)),
    })
}
/// Queue one passive class-qualified RCB attribute Read on the original association.
/// Attribute IDs: 1 RptID, 2 RptEna, 3 Resv (RP), 4 DatSet, 5 ConfRev, 6 OptFlds,
/// 7 BufTm, 8 SqNum, 9 TrgOps, 10 IntgPd, 11 GI; BR-only 12 EntryID, 13 TimeOfEntry,
/// 14 PurgeBuf, 15 ResvTms, 16 Owner. Wrong-class/unknown selectors fail before queue admission.
/// This never reserves, enables, writes or attaches a session. No active exclusive service
/// may be attached. Use take_access to copy the correlated bounded MMS scalar; the application
/// checks the requested attribute's value semantics. No input pointer is retained or I/O performed.
/// # Safety
/// Initialized exclusive stable arena; readable identifier extents are outside the entire arena.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_client_read_rcb(
    arena: *mut c_void,
    length: usize,
    invoke_id: u32,
    deadline_ms: u64,
    address: OpenIec61850ArenaRcbAddress,
    attribute_id: u32,
) -> i32 {
    let class = match address.report_class {
        1 => ReportClass::Unbuffered,
        2 => ReportClass::Buffered,
        _ => return ARG,
    };
    let Some(attribute) = attribute(class, attribute_id) else {
        return ARG;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return STATE;
    };
    if s.rcb.is_some()
        || s.lcb.is_some()
        || s.settings.is_some()
        || s.control.is_some()
        || s.control_discovery.is_some()
        || s.journal.is_some()
        || s.names.is_some()
        || s.models.is_some()
        || s.directory.is_some()
        || s.download.is_some()
        || s.upload.is_some()
    {
        return STATE;
    }
    if s.terminal != 0 {
        return s.terminal;
    }
    if deadline_ms > s.deadline || (s.have_clock && deadline_ms <= s.last_now) {
        return ARG;
    }
    let (Some(domain), Some(node), Some(instance)) = (
        unsafe { Text::new(arena, length, address.domain, 64) },
        unsafe { Text::new(arena, length, address.logical_node, 64) },
        unsafe { Text::new(arena, length, address.instance, 64) },
    ) else {
        return ARG;
    };
    let Ok(reference) = CallerRcbReference::new(domain.text(), node.text(), instance.text(), class)
    else {
        return ARG;
    };
    let limits = limits(s);
    let Ok(name) = reference.attribute_into(attribute, limits.max_identifier_length, s.item) else {
        return ARG;
    };
    let variables = [BorrowedVariableSpecification {
        name,
        alternate_access: None,
    }];
    let request = BorrowedMmsRequest::Read(BorrowedReadRequest {
        specification_with_result: false,
        variables: BorrowedVariableAccess::ListOfVariables(BorrowedVariables::from_slice(
            &variables,
        )),
    });
    if s.runner
        .queue::<Infallible>(invoke_id, deadline_ms, request, limits)
        .is_ok()
    {
        0
    } else {
        STATE
    }
}
