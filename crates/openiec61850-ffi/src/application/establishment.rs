//! Preserve structural establishment failures without publishing a partially connected handle.
use super::{OPENIEC61850_STATUS_OPERATION_FAILED, errors::ClientFailure};
use crate::{OPENIEC61850_STATUS_CANCELLED, OPENIEC61850_STATUS_RESOURCE_LIMIT};
use openiec61850_mms::ied::blocking::IedError;
use openiec61850_platform::{
    OperationContext, StdTcpConnect, StdTcpStream, TcpError, TcpErrorKind,
};
use std::time::Duration;

pub(super) fn tcp_error(error: &TcpError) -> i32 {
    match error.kind() {
        TcpErrorKind::Cancelled => OPENIEC61850_STATUS_CANCELLED,
        TcpErrorKind::TimedOut => OPENIEC61850_STATUS_RESOURCE_LIMIT,
        _ => OPENIEC61850_STATUS_OPERATION_FAILED,
    }
}
pub(super) fn tcp(
    address: std::net::SocketAddr,
    context: OperationContext<'_>,
) -> Result<StdTcpStream, i32> {
    finish_tcp(
        StdTcpConnect::start(address, context).map_err(|error| tcp_error(&error))?,
        context,
    )
}
fn finish_tcp(
    mut attempt: StdTcpConnect,
    context: OperationContext<'_>,
) -> Result<StdTcpStream, i32> {
    loop {
        if let Some(stream) = attempt
            .poll(context, context.now_ms())
            .map_err(|error| tcp_error(&error))?
        {
            return Ok(stream);
        }
        // Synchronous API only: the socket attempt itself remains nonblocking and owns its deadline.
        std::thread::sleep(Duration::from_millis(1));
    }
}
pub(super) fn protocol<E>(error: IedError<E>) -> i32 {
    let mut failure = ClientFailure::default();
    failure.record(error);
    failure.establishment_status()
}
#[cfg(test)]
mod tests;
