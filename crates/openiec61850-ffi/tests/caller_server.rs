//! The same fragmented server association tests with the caller-only runtime selected.
#![cfg(not(feature = "hosted"))]
#![allow(
    dead_code,
    reason = "Shared protocol fixtures also cover other service families"
)]
include!("../../openiec61850-mms/tests/support/borrowed_mms.rs");
use openiec61850_ffi::*;
use openiec61850_mms::error_pdu::*;
use openiec61850_mms::{data::*, variable_access::*};
include!("support/arena_mms.rs");
#[path = "arena_server/connection.rs"]
mod server_arena;

// Test-only owned readback over the same no-alloc decoder; the library's alloc feature stays off.
fn decode_write_response(input: &[u8]) -> Result<(u32, Vec<WriteResult>), VariableAccessError> {
    decode_write_response_borrowed(input).map(|(id, values)| (id, values.iter().collect()))
}
