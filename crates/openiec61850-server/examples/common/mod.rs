//! Shared setup for the loopback operational examples.
//! Standard baseline: ISO 9506-1/-2:2003 Ed.2; IEC 61850-8-1:2011+A1:2020 Ed.2.1.
//! Verification: `PROVISIONAL`; this is a bounded demonstration profile.
#![allow(
    dead_code,
    reason = "client and server compile separate subsets of shared example setup"
)]

use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::connection::{MmsPumpStatus, MmsShutdownStatus, StdMmsConnection};
use openiec61850_mms::runner::{MmsEvent, MmsRunner, MmsRunnerError};
use openiec61850_mms::server::ServerPolicy;
use openiec61850_mms::stack::MmsStackConfig;
use openiec61850_mms::{BitString, InitiateRequest};
use openiec61850_osi::TpktStreamLimits;
use openiec61850_platform::{
    MonotonicClock, NeverCancel, OperationContext, SystemMonotonicClock, TcpError,
};
use openiec61850_presentation::{ContextResult, ContextResultKind};
use std::net::SocketAddr;

pub mod model;
pub mod owned_server;
pub mod server_options;
pub mod values;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
pub const TIMEOUT_MS: u64 = 30_000;
pub const DOMAIN: &[u8] = b"DemoIEDLD0";
pub const ITEM: &[u8] = b"LLN0$CF$Cfg$setVal";

const DEMO_PARAMETER_CBB: BitString<'static> = BitString {
    unused_bits: 5,
    bytes: &[0xf0, 0],
};

fn demo_services() -> BitString<'static> {
    // Provisional ServicesSupported bits: GetNameList(1), Identify(2), Read(4), Write(5), GetVariableAccessAttributes(6),
    // DefineNamedVariableList(11), GetNamedVariableListAttributes(12), DeleteNamedVariableList(13).
    BitString {
        unused_bits: 3,
        bytes: &[0x6e, 0x1c, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    }
}

pub fn address() -> Result<Option<SocketAddr>> {
    let mut args = std::env::args().skip(1);
    let value = args.next().unwrap_or_else(|| "127.0.0.1:8102".to_owned());
    if value == "--help" {
        println!("Usage: [127.0.0.1:port] (default 8102; server accepts port 0)");
        return Ok(None);
    }
    if args.next().is_some() {
        return Err("expected at most one address".into());
    }
    let address: SocketAddr = value.parse()?;
    if !address.ip().is_loopback() {
        return Err("this unsecured demo only accepts loopback addresses".into());
    }
    Ok(Some(address))
}

pub fn context(clock: &SystemMonotonicClock) -> OperationContext<'_> {
    OperationContext::new(TIMEOUT_MS, clock, &NeverCancel)
}

pub fn check_deadline(clock: &SystemMonotonicClock) -> Result<()> {
    if clock.now_ms() >= TIMEOUT_MS {
        return Err("demo deadline elapsed (30 seconds)".into());
    }
    Ok(())
}

pub fn idle() {
    std::thread::sleep(std::time::Duration::from_millis(1));
}

pub fn event(connection: &mut StdMmsConnection, clock: &SystemMonotonicClock) -> Result<MmsEvent> {
    loop {
        check_deadline(clock)?;
        match connection.pump(context(clock), clock.now_ms())? {
            MmsPumpStatus::Event(event) => return Ok(event),
            MmsPumpStatus::EndOfStream => {
                return Err("peer disconnected before expected MMS response".into());
            }
            MmsPumpStatus::WouldBlock => idle(),
            MmsPumpStatus::Progress => {}
        }
    }
}

pub fn response(
    connection: &mut StdMmsConnection,
    clock: &SystemMonotonicClock,
) -> Result<Vec<u8>> {
    match event(connection, clock)? {
        MmsEvent::Data(data) => Ok(data),
        event => Err(format!("expected MMS data, received {event:?}").into()),
    }
}

pub fn accept_association(connection: &mut StdMmsConnection) -> Result<()> {
    let application_context = oid(&[1, 0, 9506, 2, 3]);
    let results = [1, 3].map(|_| ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(oid(&[2, 1, 1])),
        provider_reason: None,
    });
    connection.respond_association(
        None,
        None,
        &results,
        AssociateResponse {
            application_context: &application_context,
            result: AssociateResult::Accepted,
            diagnostic: AssociateDiagnostic::User(0),
            responding: None,
            authentication: None,
            application_context_names: &[],
            implementation_information: None,
            user_information: &[],
        },
    )?;
    Ok(())
}

pub fn finish(connection: &mut StdMmsConnection, clock: &SystemMonotonicClock) -> Result<()> {
    let mut write_closed = false;
    let mut peer_closed = false;
    loop {
        check_deadline(clock)?;
        if !write_closed {
            write_closed = connection.shutdown_write()? == MmsShutdownStatus::Shutdown;
        }
        if write_closed && peer_closed {
            return Ok(());
        }
        match connection.pump(context(clock), clock.now_ms())? {
            MmsPumpStatus::EndOfStream => peer_closed = true,
            MmsPumpStatus::Event(MmsEvent::Released) | MmsPumpStatus::Progress => {}
            MmsPumpStatus::WouldBlock => idle(),
            status @ MmsPumpStatus::Event(_) => {
                return Err(format!("unexpected status during shutdown: {status:?}").into());
            }
        }
    }
}
fn oid(arcs: &[u32]) -> ObjectIdentifier {
    ObjectIdentifier::new(arcs.to_vec()).expect("OID")
}

fn stack() -> MmsStackConfig {
    MmsStackConfig {
        framing: TpktStreamLimits {
            maximum_packet_len: 1_024,
            maximum_pending_transmit: 8_192,
        },
        maximum_tsdu_len: 4_096,
        ..MmsStackConfig::default()
    }
}

pub fn initiator() -> std::result::Result<MmsRunner, MmsRunnerError<TcpError>> {
    initiator_until(TIMEOUT_MS)
}

pub fn initiator_until(deadline: u64) -> std::result::Result<MmsRunner, MmsRunnerError<TcpError>> {
    stack().unsecured_initiator(
        0x1111,
        InitiateRequest {
            // Fit Presentation/Session overhead inside the explicit 4096-byte TSDU bound.
            local_detail_calling: Some(4_000),
            proposed_max_outstanding_calling: 2,
            proposed_max_outstanding_called: 1,
            proposed_nesting_level: Some(8),
            proposed_version: 1,
            proposed_parameter_cbb: DEMO_PARAMETER_CBB,
            services_supported_calling: demo_services(),
        },
        deadline,
    )
}

pub fn responder() -> std::result::Result<MmsRunner, MmsRunnerError<TcpError>> {
    stack().responder(
        0x2222,
        ServerPolicy {
            max_confirmed_pdu_size: 1_024,
            local_detail_called: None,
            max_outstanding_calling: 2,
            max_outstanding_called: 1,
            max_nesting_level: Some(8),
            version: 1,
            parameter_cbb: DEMO_PARAMETER_CBB,
            services_supported: demo_services(),
        },
    )
}
