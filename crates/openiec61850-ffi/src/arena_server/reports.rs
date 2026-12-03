//! Validated frozen report admission through the same caller-driven server connection.
pub(super) mod outbox;
use super::{
    Infallible, MmsPhase, OPENIEC61850_STATUS_INVALID_ARGUMENT, OPENIEC61850_STATUS_INVALID_STATE,
    OPENIEC61850_STATUS_MALFORMED_INPUT, OPENIEC61850_STATUS_RESOURCE_LIMIT, OpenIec61850Bytes,
    c_void, checkpoint, input, state,
};
use openiec61850_mms::{
    caller_ied::report::{CallerIedReport, ReportClass},
    data::DataLimits,
    runner::BorrowedMmsRunnerError,
    variable_access::{
        VariableAccessLimits,
        information_report::{InformationReportLimits, decode_information_report_borrowed},
    },
};
pub use outbox::*;
/// Explicit producer grammar quotas; no class, data-set identity or permissions are inferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OpenIec61850ArenaReportProducerLimits {
    /// 1 URCB, 2 BRCB; checked against the shared sequence-width grammar.
    pub class_: u32,
    /// Complete configured data-set size bound, 0..=65536 (zero permits only empty data sets).
    pub maximum_members: usize,
    /// Total MMS result fields, including metadata/references/reasons, 1..=65536.
    pub maximum_fields: usize,
    /// Nested Data depth, 1..=32.
    pub maximum_depth: usize,
    /// Data nodes per result, 1..=65536.
    pub maximum_nodes: usize,
    /// Complete Data/leaf-content byte bound, 1..=1048576.
    pub maximum_value_bytes: usize,
}
/// Validate and copy one complete original IEC report PDU into the lower queue without I/O.
/// Success means local queue admission, not delivery/acknowledgement. Refusal retains application
/// ownership of the original packet; retry those exact bytes, never re-run a model mutation.
/// Original pending confirmed request bytes/IDs are preserved; a saved confirmed reply takes
/// precedence and refuses report admission. Publication/source/destination authorization, RCB
/// scheduling, counters and buffered history remain explicit application/runtime responsibilities.
/// A packet that cannot fit an empty framed transmit queue returns RESOURCE_LIMIT.
/// Temporary transmit backpressure returns INVALID_STATE.
/// # Safety
/// Live stable exclusive server region; readable complete packet outside the entire region.
/// Serialized calls, no callback reentry; no input pointer or callback is retained.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn openiec61850_arena_server_queue_report(
    arena: *mut c_void,
    length: usize,
    now_ms: u64,
    encoded: OpenIec61850Bytes,
    config: OpenIec61850ArenaReportProducerLimits,
) -> i32 {
    let class = match config.class_ {
        1 => ReportClass::Unbuffered,
        2 => ReportClass::Buffered,
        _ => return OPENIEC61850_STATUS_INVALID_ARGUMENT,
    };
    if config.maximum_members > 65536
        || !(1..=65536).contains(&config.maximum_fields)
        || !(1..=32).contains(&config.maximum_depth)
        || !(1..=65536).contains(&config.maximum_nodes)
        || !(1..=1_048_576).contains(&config.maximum_value_bytes)
    {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    }
    let Some(encoded) = input(arena, length, encoded, 1_048_576) else {
        return OPENIEC61850_STATUS_INVALID_ARGUMENT;
    };
    let Some(s) = (unsafe { state(arena, length) }) else {
        return OPENIEC61850_STATUS_INVALID_STATE;
    };
    if s.terminal != 0 {
        return s.terminal;
    }
    if s.runner.phase() != MmsPhase::Associated || s.runner.prepared_response().is_some() {
        return OPENIEC61850_STATUS_INVALID_STATE;
    }
    let maximum = s.maximum_pdu.min(s.runner.framed_transmit_pdu_limit());
    if encoded.len() > maximum {
        return OPENIEC61850_STATUS_RESOURCE_LIMIT;
    }
    let limits = InformationReportLimits {
        max_pdu_size: maximum,
        variables: VariableAccessLimits {
            max_items: config.maximum_fields,
            data: DataLimits {
                max_encoded_size: config.maximum_value_bytes,
                max_value_octets: config.maximum_value_bytes,
                max_depth: config.maximum_depth,
                max_values: config.maximum_nodes,
            },
            ..Default::default()
        },
    };
    let Ok(report) = decode_information_report_borrowed(encoded, limits) else {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    };
    if CallerIedReport::decode(report, class, config.maximum_members).is_err() {
        return OPENIEC61850_STATUS_MALFORMED_INPUT;
    }
    if checkpoint(s, now_ms, 0) != 0 {
        return s.terminal;
    }
    match s.runner.queue_data::<Infallible>(encoded) {
        Ok(()) => 0,
        Err(BorrowedMmsRunnerError::PduLimit(_)) => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        Err(_) => OPENIEC61850_STATUS_INVALID_STATE,
    }
}
