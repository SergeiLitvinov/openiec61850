//! Owned P0 sequential client against the bundled loopback SCL server. PROVISIONAL.
mod common;
use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    client::{
        MmsClientEvent, ServiceResult,
        tcp::{IedClient, IedClientEvent},
    },
    data::Data,
    runner::{OwnedData, ReadResult, ReconnectPolicy},
    services::NameListLimits,
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
    },
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock};
fn variables() -> VariableAccess<'static> {
    VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
        domain_id: common::DOMAIN,
        item_id: common::ITEM,
    }])
}
fn main() -> Result<()> {
    let Some(address) = common::address()? else {
        return Ok(());
    };
    let clock = SystemMonotonicClock::new();
    let mut owner = IedClient::unsecured(
        address,
        ReconnectPolicy {
            maximum_attempts: 2,
            initial_delay: 100,
            maximum_delay: 500,
        },
        5000,
        common::initiator_until,
    )?;
    let mut wrote = false;
    loop {
        let event = match owner.poll(common::context(&clock), clock.now_ms())? {
            IedClientEvent::Mms { event, .. } => event,
            IedClientEvent::ReconnectScheduled { error, .. } if !wrote => {
                eprintln!("RECONNECT: {error}");
                continue;
            }
            IedClientEvent::ReconnectScheduled { .. } => {
                return Err(
                    "connection lost after mutation; application reconciliation required".into(),
                );
            }
            IedClientEvent::Stopped => return Err("unexpected terminal client".into()),
            IedClientEvent::Waiting { .. } | IedClientEvent::Connecting => {
                common::idle();
                continue;
            }
        };
        if matches!(event, MmsClientEvent::Closed) {
            println!("P0 CLIENT COMPLETE: Identify/discovery/Read/Write/Read/Conclude/release/EOF");
            break;
        }
        let client = owner.client_mut().ok_or("missing associated client")?;
        handle(client, event, &mut wrote)?;
    }
    Ok(())
}

fn handle(
    client: &mut openiec61850_mms::client::StdMmsClient,
    event: MmsClientEvent,
    wrote: &mut bool,
) -> Result<()> {
    match event {
        MmsClientEvent::Associated => {
            client.identify(TIMEOUT_MS)?;
        }
        MmsClientEvent::Identified { .. } => {
            client.logical_devices(None, NameListLimits::default(), TIMEOUT_MS)?;
        }
        MmsClientEvent::Service {
            result: ServiceResult::LogicalDevices(page),
            ..
        } => {
            if page.continue_after.is_some() {
                return Err("fixture unexpectedly requires pagination".into());
            }
            client.logical_nodes(common::DOMAIN, None, NameListLimits::default(), TIMEOUT_MS)?;
        }
        MmsClientEvent::Service {
            result: ServiceResult::LogicalNodes(page),
            ..
        } => {
            if page.continue_after.is_some() {
                return Err("fixture unexpectedly requires pagination".into());
            }
            client.read(
                &ReadRequest {
                    specification_with_result: false,
                    variables: variables(),
                },
                VariableAccessLimits::default(),
                TIMEOUT_MS,
            )?;
        }
        MmsClientEvent::Read { results, .. } if !*wrote => {
            if !matches!(
                results.as_slice(),
                [ReadResult::Success(OwnedData::Boolean(false))]
            ) {
                return Err("unexpected fixture initial value".into());
            }
            // Mark before queuing: a later failure must never restart this mutation workflow.
            *wrote = true;
            client.write(
                &WriteRequest {
                    variables: variables(),
                    values: vec![Data::Boolean(true)],
                },
                VariableAccessLimits::default(),
                TIMEOUT_MS,
            )?;
        }
        MmsClientEvent::Write { results, .. } => {
            if results != [WriteResult::Success] {
                return Err("fixture write denied".into());
            }
            client.read(
                &ReadRequest {
                    specification_with_result: false,
                    variables: variables(),
                },
                VariableAccessLimits::default(),
                TIMEOUT_MS,
            )?;
        }
        MmsClientEvent::Read { results, .. } => {
            if results != [ReadResult::Success(OwnedData::Boolean(true))] {
                return Err("fixture readback mismatch".into());
            }
            client.conclude_and_close(TIMEOUT_MS)?;
        }
        MmsClientEvent::Progress => {}
        MmsClientEvent::WouldBlock => common::idle(),
        other => return Err(format!("unexpected event: {other:?}").into()),
    }
    Ok(())
}
