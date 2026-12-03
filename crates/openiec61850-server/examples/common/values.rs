//! Shared boolean client operations: ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1 Ed.2.1; PROVISIONAL.
use super as common;
use super::{DOMAIN, ITEM, Result, TIMEOUT_MS};
use openiec61850_mms::{
    connection::StdMmsConnection,
    runner::{OwnedData, ReadResult},
    variable_access::{ObjectName, ReadRequest, VariableAccess, VariableAccessLimits},
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock, TcpError};
pub fn variables() -> VariableAccess<'static> {
    VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
        domain_id: DOMAIN,
        item_id: ITEM,
    }])
}

pub fn read(
    connection: &mut StdMmsConnection,
    clock: &SystemMonotonicClock,
    invoke: u32,
) -> Result<bool> {
    connection.runner_mut().queue_read::<TcpError>(
        invoke,
        TIMEOUT_MS,
        &ReadRequest {
            specification_with_result: false,
            variables: variables(),
        },
        VariableAccessLimits::default(),
    )?;
    let data = common::response(connection, clock)?;
    let values = connection.runner_mut().accept_read_response::<TcpError>(
        &data,
        clock.now_ms(),
        VariableAccessLimits::default(),
    )?;
    match values.as_slice() {
        [ReadResult::Success(OwnedData::Boolean(value))] => Ok(*value),
        _ => Err(format!("expected one boolean, received {values:?}").into()),
    }
}
