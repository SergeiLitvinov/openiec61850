//! Two-process loopback MMS over mutual TLS.
//! IEC 62351-3:2023 Ed.2; IEC 61850-8-1 Ed.2.1; PROVISIONAL demonstration.
use openiec61850_acse::{AssociateDiagnostic, AssociateResponse, AssociateResult};
use openiec61850_ber::ObjectIdentifier;
use openiec61850_mms::{
    BitString, InitiateRequest,
    client::{MmsClient, MmsClientEvent, ServiceResult},
    connection::{
        ClientConnectOptions, MmsClientConnect, MmsConnection, MmsPumpStatus, MmsShutdownStatus,
    },
    data::Data,
    runner::{MmsEvent, MmsRunner, OwnedData, ReadResult},
    server::ServerPolicy,
    services::NameListLimits,
    stack::MmsStackConfig,
    variable_access::{
        ObjectName, ReadRequest, VariableAccess, VariableAccessLimits, WriteRequest, WriteResult,
    },
};
use openiec61850_platform::{
    AcceptStatus, ByteListener, MonotonicClock, NeverCancel, OperationContext, StdTcpListener,
    StdTcpStream, SystemMonotonicClock,
};
use openiec61850_presentation::{ContextResult, ContextResultKind};
use openiec61850_security::{
    certificate::{CertificateGeneration, CredentialHandle, TrustStoreHandle},
    rustls::{RustlsProfile, RustlsProvider, RustlsSession},
    stream::TlsRequiredStream,
    tls::{
        PeerAuthentication, RevocationPolicy, SessionResumption, TlsPolicy, TlsRole,
        TlsSessionConfig,
    },
};
use openiec61850_server::{
    authorization::{
        AuthenticationEvidence, AuthorizationDecision, AuthorizationDenyReason,
        AuthorizationPolicy, AuthorizationRequest, AuthorizationSubject,
    },
    fixed_model::{FixedMmsModel, FixedModelLimits},
    report_control::AssociationId,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
};
use std::{error::Error, fs, io::Write, net::SocketAddr, path::Path, sync::Arc, time::Duration};
type Result<T> = std::result::Result<T, Box<dyn Error>>;
static TLS_EVENTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

type Stream = TlsRequiredStream<StdTcpStream, RustlsSession, SystemMonotonicClock>;
const DEADLINE: u64 = 30_000;
fn context(clock: &SystemMonotonicClock) -> OperationContext<'_> {
    OperationContext::new(DEADLINE, clock, &NeverCancel)
}
fn idle() {
    std::thread::sleep(Duration::from_millis(1));
}
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(&mut file, 1024 * 1024 + 1),
        &mut bytes,
    )?;
    if bytes.len() > 1024 * 1024 {
        return Err("credential file exceeds 1 MiB".into());
    }
    Ok(bytes)
}
fn init(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory)?;
    for role in ["client", "server"] {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        for (suffix, bytes) in [
            ("der", cert.der().to_vec()),
            ("key.der", signing_key.serialize_der()),
        ] {
            let path = directory.join(format!("{role}.{suffix}"));
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?
                .write_all(&bytes)?;
        }
    }
    println!(
        "Created separate loopback test credentials; revocation checking is unavailable in this fixture."
    );
    Ok(())
}
fn stream(
    socket: StdTcpStream,
    role: TlsRole,
    directory: &Path,
    clock: &SystemMonotonicClock,
) -> Result<Stream> {
    let local = if role == TlsRole::Client {
        "client"
    } else {
        "server"
    };
    let peer = if role == TlsRole::Client {
        "server"
    } else {
        "client"
    };
    let certificate = CertificateDer::from(read_bounded(&directory.join(format!("{local}.der")))?);
    let key: PrivateKeyDer<'static> =
        PrivatePkcs8KeyDer::from(read_bounded(&directory.join(format!("{local}.key.der")))?).into();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(read_bounded(
        &directory.join(format!("{peer}.der")),
    )?))?;
    let crypto = Arc::new(rustls::crypto::ring::default_provider());
    let credential = CredentialHandle::new(1).ok_or("credential handle")?;
    let trust = TrustStoreHandle::new(1).ok_or("trust handle")?;
    let properties = RustlsProfile {
        generation: CertificateGeneration::new(1).ok_or("generation")?,
        peer_authentication: PeerAuthentication::Required,
        revocation_checked: false,
        resumption: SessionResumption::Disabled,
    };
    let mut provider = RustlsProvider::new();
    match role {
        TlsRole::Client => {
            let mut config = ClientConfig::builder_with_provider(crypto)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![certificate], key)?;
            config.resumption = rustls::client::Resumption::disabled();
            provider.register_client(credential, trust, Arc::new(config), properties);
        }
        TlsRole::Server => {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(roots.into(), crypto.clone())
                    .build()?;
            let mut config = ServerConfig::builder_with_provider(crypto)
                .with_safe_default_protocol_versions()?
                .with_client_cert_verifier(verifier)
                .with_single_cert(vec![certificate], key)?;
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            provider.register_server(credential, trust, Arc::new(config), properties);
        }
    }
    Ok(Stream::start_audited(
        socket,
        &mut provider,
        TlsSessionConfig {
            role,
            policy: TlsPolicy {
                revocation: RevocationPolicy::BestEffort,
                max_plaintext_octets: 16 * 1024,
                max_ciphertext_octets: 64 * 1024,
                ..TlsPolicy::default()
            },
            credential,
            trust_store: trust,
            expected_peer_name: (role == TlsRole::Client).then_some("localhost"),
            started_at_ms: clock.now_ms(),
        },
        clock.clone(),
        |_| {
            TLS_EVENTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        },
    )?)
}
fn bits() -> BitString<'static> {
    BitString {
        unused_bits: 3,
        bytes: &[0x6c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    }
}
fn runner(client: bool) -> Result<MmsRunner> {
    let config = MmsStackConfig::default();
    Ok(if client {
        config.unsecured_initiator::<std::io::Error>(
            1,
            InitiateRequest {
                local_detail_calling: Some(65536),
                proposed_max_outstanding_calling: 1,
                proposed_max_outstanding_called: 1,
                proposed_nesting_level: Some(8),
                proposed_version: 1,
                proposed_parameter_cbb: BitString {
                    unused_bits: 5,
                    bytes: &[0xf1, 0, 0],
                },
                services_supported_calling: bits(),
            },
            DEADLINE,
        )?
    } else {
        config.responder::<std::io::Error>(
            2,
            ServerPolicy {
                max_confirmed_pdu_size: 65536,
                local_detail_called: Some(65536),
                max_outstanding_calling: 1,
                max_outstanding_called: 1,
                max_nesting_level: Some(8),
                version: 1,
                parameter_cbb: BitString {
                    unused_bits: 5,
                    bytes: &[0xf1, 0, 0],
                },
                services_supported: bits(),
            },
        )?
    })
}
fn access() -> VariableAccess<'static> {
    VariableAccess::ListOfVariables(vec![ObjectName::DomainSpecific {
        domain_id: b"DemoIEDLD0",
        item_id: b"LLN0$CF$Cfg$setVal",
    }])
}
fn event(client: &mut MmsClient<Stream>, clock: &SystemMonotonicClock) -> Result<MmsClientEvent> {
    loop {
        match client.poll(context(clock), clock.now_ms())? {
            MmsClientEvent::Progress => {}
            MmsClientEvent::WouldBlock => idle(),
            event => return Ok(event),
        }
    }
}
fn client(address: SocketAddr, directory: &Path, clock: &SystemMonotonicClock) -> Result<()> {
    let socket = StdTcpStream::connect(address, context(clock))?;
    let mut client = MmsClient::new(MmsClientConnect::new(
        stream(socket, TlsRole::Client, directory, clock)?,
        runner(true)?,
        ClientConnectOptions::default(),
        DEADLINE,
    )?);
    if !matches!(event(&mut client, clock)?, MmsClientEvent::Associated) {
        return Err("association refused".into());
    }
    let info = client
        .transport()
        .and_then(Stream::channel_info)
        .ok_or("TLS identity absent")?;
    println!(
        "TLS {:?} generation {} peer {}",
        info.version,
        info.generation.get(),
        info.peer_identity.principal
    );
    client.identify(DEADLINE)?;
    if !matches!(
        event(&mut client, clock)?,
        MmsClientEvent::Identified { .. }
    ) {
        return Err("Identify failed".into());
    }
    client.logical_devices(None, NameListLimits::default(), DEADLINE)?;
    if !matches!(event(&mut client,clock)?,MmsClientEvent::Service{result:ServiceResult::LogicalDevices(page),..} if page.identifiers==[b"DemoIEDLD0"])
    {
        return Err("device directory mismatch".into());
    }
    client.logical_nodes(b"DemoIEDLD0", None, NameListLimits::default(), DEADLINE)?;
    if !matches!(event(&mut client,clock)?,MmsClientEvent::Service{result:ServiceResult::LogicalNodes(page),..} if page.logical_nodes==[b"LLN0"])
    {
        return Err("node directory mismatch".into());
    }
    for updated in [false, true] {
        if updated {
            client.write(
                &WriteRequest {
                    variables: access(),
                    values: vec![Data::Boolean(true)],
                },
                VariableAccessLimits::default(),
                DEADLINE,
            )?;
            if !matches!(event(&mut client,clock)?,MmsClientEvent::Write{results,..} if results==[WriteResult::Success])
            {
                return Err("Write failed".into());
            }
        }
        client.read(
            &ReadRequest {
                specification_with_result: false,
                variables: access(),
            },
            VariableAccessLimits::default(),
            DEADLINE,
        )?;
        if !matches!(event(&mut client,clock)?,MmsClientEvent::Read{results,..} if results==[ReadResult::Success(OwnedData::Boolean(updated))])
        {
            return Err("Read mismatch".into());
        }
    }
    client.close(DEADLINE)?;
    if !matches!(event(&mut client, clock)?, MmsClientEvent::Closed) {
        return Err("normal close failed".into());
    }
    println!(
        "TLS MMS CLIENT COMPLETE: Identify, devices, nodes, Read/Write/Read, release, close-notify, EOF"
    );
    Ok(())
}
struct Policy(String);
impl AuthorizationPolicy for Policy {
    fn authorize(&self, request: AuthorizationRequest<'_>) -> AuthorizationDecision {
        if request.subject.evidence.tls && request.subject.principal == Some(&self.0) {
            AuthorizationDecision::Permit
        } else {
            AuthorizationDecision::Deny(AuthorizationDenyReason::InsufficientAuthentication)
        }
    }
}
fn accept(connection: &mut MmsConnection<Stream>) -> Result<()> {
    let app = ObjectIdentifier::new(vec![1, 0, 9506, 2, 3])?;
    let results = [1, 3].map(|_| ContextResult {
        result: ContextResultKind::Acceptance,
        transfer_syntax: Some(ObjectIdentifier::new(vec![2, 1, 1]).expect("fixed OID")),
        provider_reason: None,
    });
    connection.respond_association(
        None,
        None,
        &results,
        AssociateResponse {
            application_context: &app,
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
fn server(address: SocketAddr, directory: &Path, clock: &SystemMonotonicClock) -> Result<()> {
    let mut model = scl_model()?;
    let listener = StdTcpListener::bind(address)?;
    println!(
        "TLS MMS LISTENING {}",
        listener.local_address().ok_or("listener address")?
    );
    std::io::stdout().flush()?;
    let socket = loop {
        context(clock).checkpoint()?;
        match listener.accept()? {
            AcceptStatus::Accepted(socket) => break socket,
            AcceptStatus::WouldBlock => idle(),
        }
    };
    let mut connection = MmsConnection::new(
        stream(socket, TlsRole::Server, directory, clock)?,
        runner(false)?,
    );
    drop(listener);
    let mut binding = None;
    let mut releasing = false;
    let mut write_closed = false;
    let mut peer_closed = false;
    loop {
        let status = if let Some((info, policy)) = &binding {
            if connection.stream().channel_info() != Some(info) {
                return Err("TLS generation/identity changed".into());
            }
            model.pump_connection_authorized(
                &mut connection,
                context(clock),
                clock.now_ms(),
                AuthorizationSubject {
                    association: AssociationId(1),
                    principal: Some(&info.peer_identity.principal),
                    evidence: AuthenticationEvidence {
                        acse: false,
                        tls: true,
                    },
                },
                policy,
            )?
        } else {
            connection.pump(context(clock), clock.now_ms())?
        };
        match status {
            MmsPumpStatus::Event(MmsEvent::AssociationRequested { .. }) => {
                let info = connection
                    .stream()
                    .channel_info()
                    .ok_or("TLS validation missing")?
                    .clone();
                let policy = Policy(info.peer_identity.principal.clone());
                println!(
                    "TLS AUTHENTICATED generation {} peer {}",
                    info.generation.get(),
                    info.peer_identity.principal
                );
                binding = Some((info, policy));
                accept(&mut connection)?;
            }
            MmsPumpStatus::Event(MmsEvent::ConcludeRequested) => {
                connection
                    .runner_mut()
                    .respond_conclude::<<Stream as openiec61850_platform::ByteStream>::Error>()?;
            }
            MmsPumpStatus::Event(MmsEvent::ReleaseRequested { .. }) => {
                connection
                    .runner_mut()
                    .respond_release::<<Stream as openiec61850_platform::ByteStream>::Error>(
                        None,
                    )?;
                releasing = true;
            }
            MmsPumpStatus::EndOfStream if releasing => peer_closed = true,
            MmsPumpStatus::WouldBlock => idle(),
            MmsPumpStatus::Progress => {}
            other => return Err(format!("unexpected server event: {other:?}").into()),
        }
        if releasing && !write_closed {
            write_closed = connection.shutdown_write()? == MmsShutdownStatus::Shutdown;
        }
        if write_closed && peer_closed {
            break;
        }
    }
    println!(
        "TLS SECURITY EVENTS: {}",
        TLS_EVENTS.load(std::sync::atomic::Ordering::Relaxed)
    );
    println!("TLS MMS SERVER COMPLETE: authorization, release, close-notify, EOF");
    Ok(())
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [help] if help == "--help" => {
            println!("tls_mms init DIR | server ADDRESS DIR | client ADDRESS DIR");
            println!(
                "Loopback test profile; mutual certificates, no resumption, revocation BestEffort."
            );
            Ok(())
        }
        [command, directory] if command == "init" => init(Path::new(directory)),
        [command, address, directory] if command == "client" || command == "server" => {
            let address: SocketAddr = address.parse()?;
            if !address.ip().is_loopback() || (command == "client" && address.port() == 0) {
                return Err("expected loopback address (client port must be nonzero)".into());
            }
            let clock = SystemMonotonicClock::new();
            if command == "client" {
                client(address, Path::new(directory), &clock)
            } else {
                server(address, Path::new(directory), &clock)
            }
        }
        _ => Err("expected init DIR | server ADDRESS DIR | client ADDRESS DIR; use --help".into()),
    }
}

fn scl_model() -> Result<FixedMmsModel> {
    use openiec61850_scl::{
        instance_model,
        model::DocumentKind,
        runtime::RuntimeLimits,
        type_model::TypeModelLimits,
        version::{CompatibilityPolicy, SclEdition},
    };
    use openiec61850_server::scl_model::{SclServerSelection, fixed_model_from_instances};
    let instances = instance_model::generate(
        include_bytes!("../../openiec61850-server/examples/fixtures/demo.icd"),
        DocumentKind::Icd,
        CompatibilityPolicy::Exact(SclEdition::Edition2_0),
        RuntimeLimits::default(),
        TypeModelLimits::default(),
        instance_model::InstanceLimits::default(),
    )?;
    Ok(fixed_model_from_instances(
        &instances,
        SclServerSelection {
            ied_name: "DemoIED",
            access_point_name: "AP1",
        },
        b"open-libiec61850",
        b"tls-scl-demo",
        b"1",
        FixedModelLimits::default(),
    )?)
}
