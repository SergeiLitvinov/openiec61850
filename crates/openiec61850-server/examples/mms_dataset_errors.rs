//! Bounded loopback peer probe: explicit duplicate creation and association-list quota.
//! Independently authored public-wire harness; PROVISIONAL, not a normative oracle.
mod common;
use common::{Result, TIMEOUT_MS};
use openiec61850_mms::{
    connection::StdMmsConnection,
    runner::{MmsEvent, NegativeResponse},
    services::NameListLimits,
    variable_access::{NamedVariableListWithAccess, ObjectName, VariableSpecification},
};
use openiec61850_platform::{MonotonicClock, SystemMonotonicClock, TcpError};
fn define(
    connection: &mut StdMmsConnection,
    clock: &SystemMonotonicClock,
    id: u32,
    name: &[u8],
    domain: &[u8],
    item: &[u8],
) -> Result<Option<NegativeResponse>> {
    connection.runner_mut().queue_define_data_set::<TcpError>(
        id,
        TIMEOUT_MS,
        &NamedVariableListWithAccess {
            name: ObjectName::AssociationSpecific(name),
            variables: vec![VariableSpecification {
                name: ObjectName::DomainSpecific {
                    domain_id: domain,
                    item_id: item,
                },
                alternate_access: None,
            }],
        },
    )?;
    let data = common::response(connection, clock)?;
    if matches!(data.first(), Some(0xa2 | 0xa4)) {
        let (actual, response) = connection
            .runner_mut()
            .accept_negative_response::<TcpError>(&data, clock.now_ms())?;
        if actual != id {
            return Err("wrong negative invoke ID".into());
        }
        return Ok(Some(response));
    }
    connection
        .runner_mut()
        .accept_define_data_set::<TcpError>(&data, clock.now_ms())?;
    Ok(None)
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
        return Err("association rejected".into());
    }
    connection
        .runner_mut()
        .queue_logical_devices::<TcpError>(1, TIMEOUT_MS, None)?;
    let data = common::response(&mut connection, &clock)?;
    let domains = connection.runner_mut().accept_logical_devices::<TcpError>(
        &data,
        clock.now_ms(),
        NameListLimits::default(),
    )?;
    let domain = domains.identifiers.first().ok_or("no domain")?;
    connection
        .runner_mut()
        .queue_variable_names::<TcpError>(2, TIMEOUT_MS, domain, None)?;
    let data = common::response(&mut connection, &clock)?;
    let variables = connection.runner_mut().accept_variable_names::<TcpError>(
        &data,
        clock.now_ms(),
        NameListLimits::default(),
    )?;
    let item = variables.identifiers.first().ok_or("no variable")?;
    if define(&mut connection, &clock, 3, b"probe0", domain, item)?.is_some() {
        return Err("initial definition failed".into());
    }
    let duplicate = define(&mut connection, &clock, 4, b"probe0", domain, item)?
        .ok_or("duplicate was accepted")?;
    println!("DUPLICATE {duplicate:?}");
    let mut exhausted = false;
    for index in 1..=64u32 {
        let name = format!("probe{index}");
        if let Some(error) = define(
            &mut connection,
            &clock,
            index + 4,
            name.as_bytes(),
            domain,
            item,
        )? {
            println!("QUOTA {error:?} after {index} successful definitions");
            exhausted = true;
            break;
        }
    }
    if !exhausted {
        return Err("no quota within the explicit 64-list probe budget".into());
    }
    // Every list is association-specific. Release removes them without broad Delete requests.
    connection.runner_mut().begin_release::<TcpError>(None)?;
    if !matches!(common::event(&mut connection, &clock)?, MmsEvent::Released) {
        return Err("release failed".into());
    }
    common::finish(&mut connection, &clock)
}
