//! Fixed-scenario unsecured loopback MMS client.
//! Standard baseline: ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1.
//! Verification: `PROVISIONAL`.
mod common;

use common::values::{read, variables};
use common::{DOMAIN, ITEM, Result, TIMEOUT_MS};
use openiec61850_mms::{
    connection::StdMmsConnection,
    data::Data,
    runner::MmsEvent,
    services::NameListLimits,
    variable_access::{VariableAccessLimits, WriteRequest, WriteResult},
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock, TcpError};

fn discover(connection: &mut StdMmsConnection, clock: &SystemMonotonicClock) -> Result<()> {
    connection
        .runner_mut()
        .queue_logical_devices::<TcpError>(2, TIMEOUT_MS, None)?;
    let data = common::response(connection, clock)?;
    let page = connection.runner_mut().accept_logical_devices::<TcpError>(
        &data,
        clock.now_ms(),
        NameListLimits::default(),
    )?;
    if page.continue_after.is_some() || page.identifiers != [DOMAIN.to_vec()] {
        return Err(format!("unexpected demo device directory: {page:?}").into());
    }
    println!("DEVICE {}", String::from_utf8_lossy(DOMAIN));
    connection
        .runner_mut()
        .queue_logical_nodes::<TcpError>(3, TIMEOUT_MS, DOMAIN, None)?;
    let data = common::response(connection, clock)?;
    let page = connection.runner_mut().accept_logical_nodes::<TcpError>(
        &data,
        clock.now_ms(),
        NameListLimits::default(),
    )?;
    if page.continue_after.is_some() || page.logical_nodes != [b"LLN0".to_vec()] {
        return Err(format!("unexpected demo node directory: {page:?}").into());
    }
    println!("NODE LLN0");
    Ok(())
}

fn main() -> Result<()> {
    let Some(address) = common::address()? else {
        return Ok(());
    };
    let clock = SystemMonotonicClock::new();
    let mut runner = common::initiator()?;
    runner.begin::<TcpError>(None, None, Some(8))?;
    let mut connection = StdMmsConnection::connect(address, common::context(&clock), runner)?;
    if !matches!(
        common::event(&mut connection, &clock)?,
        MmsEvent::Associated(_)
    ) {
        return Err("association was not accepted".into());
    }
    connection
        .runner_mut()
        .queue_identify::<TcpError>(1, TIMEOUT_MS)?;
    let data = common::response(&mut connection, &clock)?;
    let identity = connection
        .runner_mut()
        .accept_identify_response::<TcpError>(&data, clock.now_ms())?;
    println!(
        "IDENTIFY {} / {}",
        String::from_utf8_lossy(&identity.vendor_name),
        String::from_utf8_lossy(&identity.model_name)
    );
    discover(&mut connection, &clock)?;
    let before = read(&mut connection, &clock, 4)?;
    if before {
        return Err("SCL instance override should initialize the demo value to false".into());
    }
    println!("READ {} = {before}", String::from_utf8_lossy(ITEM));
    connection.runner_mut().queue_write::<TcpError>(
        5,
        TIMEOUT_MS,
        &WriteRequest {
            variables: variables(),
            values: vec![Data::Boolean(true)],
        },
        VariableAccessLimits::default(),
    )?;
    let data = common::response(&mut connection, &clock)?;
    let results = connection.runner_mut().accept_write_response::<TcpError>(
        &data,
        clock.now_ms(),
        VariableAccessLimits::default(),
    )?;
    if results != [WriteResult::Success] {
        return Err(format!("Write failed: {results:?}").into());
    }
    let after = read(&mut connection, &clock, 6)?;
    if !after {
        return Err("Read after Write did not return true".into());
    }
    println!("WRITE + READ = {after}");
    connection.runner_mut().begin_release::<TcpError>(None)?;
    if !matches!(common::event(&mut connection, &clock)?, MmsEvent::Released) {
        return Err("expected normal ACSE release".into());
    }
    common::finish(&mut connection, &clock)?;
    println!("CLIENT COMPLETE: Identify, discovery, Read/Write/Read, release, TCP EOF");
    Ok(())
}
