//! Read-only observer for the two-client shared-model scenario.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1; PROVISIONAL.
mod common;

use common::Result;
use openiec61850_mms::{connection::StdMmsConnection, runner::MmsEvent};
use openiec61850_platform::{SystemMonotonicClock, TcpError};
use std::io::Write;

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
        return Err("observer association was not accepted".into());
    }
    if common::values::read(&mut connection, &clock, 7)? {
        return Err("start the observer before the writer: initial value must be false".into());
    }
    println!("OBSERVING false: ready for the writer");
    std::io::stdout().flush()?;
    loop {
        common::check_deadline(&clock)?;
        if common::values::read(&mut connection, &clock, 7)? {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    println!("OBSERVED true: another client changed the shared value");
    connection.runner_mut().begin_release::<TcpError>(None)?;
    if !matches!(common::event(&mut connection, &clock)?, MmsEvent::Released) {
        return Err("expected observer release".into());
    }
    common::finish(&mut connection, &clock)?;
    println!("OBSERVER COMPLETE: read-only observation, release, TCP EOF");
    Ok(())
}
