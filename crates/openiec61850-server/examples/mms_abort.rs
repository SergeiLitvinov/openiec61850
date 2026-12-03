//! Bounded ACSE user Abort after a read-only Identify.
//! ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1 Ed.2.1; PROVISIONAL.
mod common;
use openiec61850_mms::{
    client::{MmsClientEvent, StdMmsClient},
    connection::ClientConnectOptions,
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};

fn main() -> common::Result<()> {
    let Some(address) = common::address()? else {
        return Ok(());
    };
    if address.port() == 0 {
        return Err("client requires a nonzero port".into());
    }
    let clock = SystemMonotonicClock::new();
    let mut client = StdMmsClient::connect(
        address,
        common::context(&clock),
        common::initiator()?,
        ClientConnectOptions::default(),
    )?;
    loop {
        match client.poll(common::context(&clock), clock.now_ms())? {
            MmsClientEvent::Associated => {
                client.identify(common::TIMEOUT_MS)?;
            }
            MmsClientEvent::Identified { result, .. } => {
                println!(
                    "IDENTIFY {} / {}",
                    String::from_utf8_lossy(&result.vendor_name),
                    String::from_utf8_lossy(&result.model_name)
                );
                client.abort(clock.now_ms().saturating_add(5_000).min(common::TIMEOUT_MS))?;
            }
            MmsClientEvent::Aborted => {
                println!("ABORT COMPLETE: output drained and peer EOF; no ACSE acknowledgement");
                return Ok(());
            }
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            other => return Err(format!("unexpected client event: {other:?}").into()),
        }
    }
}
