//! Bounded online type query; ISO 9506-2:2003 14.9, PROVISIONAL.
mod common;
use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    client::{MmsClientEvent, MmsClientState, ServiceResult, StdMmsClient},
    connection::ClientConnectOptions,
    variable_access::{ObjectName, type_description::TypeLimits},
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};
fn next(client: &mut StdMmsClient, clock: &SystemMonotonicClock) -> Result<MmsClientEvent> {
    loop {
        match client.poll(common::context(clock), clock.now_ms())? {
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => common::idle(),
            event => return Ok(event),
        }
    }
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args == ["--help"] {
        println!("Usage: mms_types ADDRESS DOMAIN ITEM (loopback; resolved type query)");
        return Ok(());
    }
    if args.len() != 3 {
        return Err("expected ADDRESS DOMAIN ITEM".into());
    }
    let address: std::net::SocketAddr = args[0].parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("expected loopback nonzero port".into());
    }
    let clock = SystemMonotonicClock::new();
    let mut client = StdMmsClient::connect(
        address,
        common::context(&clock),
        common::initiator()?,
        ClientConnectOptions::default(),
    )?;
    if !matches!(next(&mut client, &clock)?, MmsClientEvent::Associated) {
        return Err("expected association".into());
    }
    client.variable_attributes(
        ObjectName::DomainSpecific {
            domain_id: args[1].as_bytes(),
            item_id: args[2].as_bytes(),
        },
        TypeLimits::default(),
        TIMEOUT_MS,
    )?;
    let outcome = next(&mut client, &clock)?;
    if client.state() == MmsClientState::Ready {
        client.close(TIMEOUT_MS)?;
        if !matches!(next(&mut client, &clock)?, MmsClientEvent::Closed) {
            return Err("expected release and EOF".into());
        }
    }
    match outcome {
        MmsClientEvent::Service {
            result: ServiceResult::VariableAttributes(attributes),
            ..
        } => {
            println!("TYPE {} / {}: {attributes:#?}", args[1], args[2]);
            println!("TYPE QUERY COMPLETE: release, TCP EOF");
            Ok(())
        }
        other => Err(format!("type query failed: {other:?} (association released)").into()),
    }
}
