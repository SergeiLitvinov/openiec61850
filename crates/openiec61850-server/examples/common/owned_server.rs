//! Owned server example policy and bounded event loop.
//! PROVISIONAL; unsecured access is explicitly permitted only on loopback.
use super::{Result, TIMEOUT_MS};
use openiec61850_mms::error_pdu::ConcludeErrorEncoding;
use openiec61850_mms::runner::{MmsRunner, MmsRunnerError};
use openiec61850_platform::{
    AdmissionLimits, MonotonicClock, NeverCancel, OperationContext, PeerMetadata, StdTcpStream,
    SystemMonotonicClock, TcpError,
};
use openiec61850_server::StdIedServer;
use openiec61850_server::{
    authorization::{AuthorizationDecision, AuthorizationPolicy, AuthorizationRequest},
    connection_set::{ConnectionClosed, ServerShutdown},
    fixed_server::{
        FixedServerApplication, FixedServerClose, FixedServerEvent, FixedServerLimits,
        ServerIdentity,
    },
};
use std::io::Write;

struct LoopbackApplication {
    refuse_conclude_once: Option<ConcludeErrorEncoding>,
    audit_count: std::cell::Cell<u64>,
}
impl AuthorizationPolicy for LoopbackApplication {
    fn authorize(&self, _request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        AuthorizationDecision::Permit
    }
}
impl FixedServerApplication<StdTcpStream> for LoopbackApplication {
    fn security_event(&self, _event: openiec61850_server::fixed_server::ServerAuditEvent) {
        self.audit_count
            .set(self.audit_count.get().saturating_add(1));
    }
    fn responder(
        &mut self,
        _peer: PeerMetadata,
    ) -> std::result::Result<MmsRunner, MmsRunnerError<TcpError>> {
        super::responder()
    }
    fn conclude_refusal(
        &mut self,
        _id: openiec61850_server::connection_set::ServerConnectionId,
        _identity: &ServerIdentity,
    ) -> Option<ConcludeErrorEncoding> {
        self.refuse_conclude_once.take()
    }
    fn authenticate(&mut self, stream: &StdTcpStream) -> Option<ServerIdentity> {
        use openiec61850_platform::ByteStream;
        stream
            .peer_metadata()
            .remote_address
            .filter(|address| address.ip().is_loopback())
            .map(|_| ServerIdentity::anonymous())
    }
}

pub fn run(expected_clients: usize) -> Result<bool> {
    run_with_conclude_refusal(expected_clients, None)
}

pub fn run_with_conclude_refusal(
    expected_clients: usize,
    refuse_conclude_once: Option<ConcludeErrorEncoding>,
) -> Result<bool> {
    let Some(options) = super::server_options::options()? else {
        return Ok(false);
    };
    let model = super::model::load(&options.source)?;
    let clock = SystemMonotonicClock::new();
    let mut server = StdIedServer::bind_unsecured(
        options.address,
        model,
        LoopbackApplication {
            refuse_conclude_once,
            audit_count: std::cell::Cell::new(0),
        },
        FixedServerLimits {
            admission: AdmissionLimits {
                max_connections: expected_clients,
                max_handshakes: expected_clients,
                max_buffered_octets: expected_clients * 8 * 1024 * 1024,
            },
            buffered_octets_per_connection: 8 * 1024 * 1024,
            handshake_timeout_ms: 5_000,
            association_timeout_ms: TIMEOUT_MS,
            close_timeout_ms: 5_000,
        },
    )?;
    println!(
        "LISTENING {}",
        server.local_address().ok_or("missing bound address")?
    );
    std::io::stdout().flush()?;
    let mut accepted = 0;
    let mut completed = 0;
    let mut failed = false;
    while server.shutdown_state() != ServerShutdown::Stopped {
        let now = clock.now_ms();
        if now >= TIMEOUT_MS {
            server.begin_shutdown(TIMEOUT_MS);
        }
        let context = OperationContext::new(TIMEOUT_MS + 1_000, &clock, &NeverCancel);
        match server.poll(context, now)? {
            FixedServerEvent::Accepted(id) => {
                accepted += 1;
                println!("ACCEPTED {id:?}");
                if accepted == expected_clients {
                    let deadline = if expected_clients == 1 {
                        TIMEOUT_MS
                    } else {
                        (now + 5_000).min(TIMEOUT_MS)
                    };
                    server.begin_shutdown(deadline);
                    println!("DRAINING: all expected clients admitted");
                }
            }
            FixedServerEvent::Associated(id) => println!("ASSOCIATED {id:?} unsecured"),
            FixedServerEvent::Concluding(_) => println!("MMS CONCLUDED"),
            FixedServerEvent::ConcludeRefused(_) => {
                println!("MMS CONCLUDE REFUSED: continue communication");
            }
            FixedServerEvent::Releasing(_) => {}
            FixedServerEvent::Closed {
                id,
                release_requested: true,
                reason: FixedServerClose::Connection(ConnectionClosed::EndOfStream),
            } => {
                completed += 1;
                println!("CLOSED {id:?}: released and drained");
            }
            FixedServerEvent::Closed { id, reason, .. } => {
                eprintln!("FAILED {id:?}: {reason:?}");
                failed = true;
            }
            FixedServerEvent::AcceptFailed(error) => {
                eprintln!("ACCEPT FAILED: {error:?}");
                failed = true;
                server.begin_shutdown(now);
            }
            FixedServerEvent::Idle => super::idle(),
        }
    }
    let usage = server.usage();
    if usage.connections != 0 || usage.handshakes != 0 || usage.buffered_octets != 0 {
        return Err("admission accounting did not return to zero".into());
    }
    if failed || completed != expected_clients {
        return Err(
            format!("expected {expected_clients} clean releases, completed {completed}").into(),
        );
    }
    println!(
        "SECURITY EVENTS: {}",
        server.application_mut().audit_count.get()
    );
    Ok(true)
}
