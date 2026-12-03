//! Optional software TLS backend built on `rustls` with its `ring` provider.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0. Verification: `PROVISIONAL`.
//! This feature is a transport implementation, not a fixed IEC 62351 deployment profile.

use std::collections::HashMap;
use std::fmt;
use std::fmt::Write as _;
use std::io::{self, Cursor, Read, Write};
use std::sync::Arc;

use ::rustls::pki_types::ServerName;
use ::rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, ServerConfig, ServerConnection,
};
use sha2::{Digest, Sha256};
mod resumption;

use crate::certificate::{
    CertificateGeneration, CredentialHandle, TrustStoreHandle, ValidatedPeerIdentity,
};
use crate::tls::{
    PeerAuthentication, RevocationPolicy, SessionResumption, TlsChannelInfo, TlsPolicy,
    TlsProgress, TlsProvider, TlsRole, TlsSession, TlsSessionConfig, TlsState, TlsVersion,
};

type ProfileKey = (CredentialHandle, TrustStoreHandle);

/// Auditable properties of an application-built `rustls` configuration.
///
/// Rustls configuration internals do not expose whether the selected verifier was built with a
/// current CRL. Registration therefore requires the application to declare that property; a
/// policy requiring revocation fails closed unless it is declared.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustlsProfile {
    /// Credential/trust generation represented by the configuration.
    pub generation: CertificateGeneration,
    /// Peer-certificate behavior configured in the rustls verifier.
    pub peer_authentication: PeerAuthentication,
    /// Whether the verifier performs a current revocation check.
    pub revocation_checked: bool,
    /// Session-resumption behavior configured in the rustls configuration.
    pub resumption: SessionResumption,
}

#[derive(Clone)]
struct ClientProfile {
    config: Arc<ClientConfig>,
    properties: RustlsProfile,
}

#[derive(Clone)]
struct ServerProfile {
    resumption_scope: Option<[u8; 32]>,
    config: Arc<ServerConfig>,
    properties: RustlsProfile,
}

/// Opt-in registry of application-built rustls client and server configurations.
///
/// Private keys remain inside rustls signing-key objects. Protocol crates and default builds do not
/// depend on this backend.
#[derive(Default)]
pub struct RustlsProvider {
    clients: HashMap<ProfileKey, ClientProfile>,
    servers: HashMap<ProfileKey, ServerProfile>,
}

impl RustlsProvider {
    /// Creates an empty provider registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or atomically replaces one client configuration.
    ///
    /// Every registration creates a fresh client-identity resolver boundary. The supplied cache,
    /// verifier, key selection and TLS settings remain in use, but sessions cached before this
    /// registration cannot resume under it. Connections within one registration can still resume.
    pub fn register_client(
        &mut self,
        credential: CredentialHandle,
        trust_store: TrustStoreHandle,
        config: Arc<ClientConfig>,
        properties: RustlsProfile,
    ) {
        let config = resumption::client_config(config);
        self.clients.insert(
            (credential, trust_store),
            ClientProfile { config, properties },
        );
    }

    /// Registers or atomically replaces one server configuration.
    ///
    /// Each registration creates a fresh scope for cached sessions and authenticated tickets.
    /// Existing connections keep their scope. If the provider cannot generate the scope,
    /// starting a session fails until the profile is registered successfully again.
    pub fn register_server(
        &mut self,
        credential: CredentialHandle,
        trust_store: TrustStoreHandle,
        config: Arc<ServerConfig>,
        properties: RustlsProfile,
    ) {
        let mut scope = [0; 32];
        let resumption_scope = config
            .crypto_provider()
            .secure_random
            .fill(&mut scope)
            .ok()
            .map(|()| scope);
        self.servers.insert(
            (credential, trust_store),
            ServerProfile {
                resumption_scope,
                config,
                properties,
            },
        );
    }

    /// Removes both client and server configurations matching an opaque credential handle.
    pub fn remove_credential(&mut self, credential: CredentialHandle) {
        self.clients
            .retain(|(current, _), _| *current != credential);
        self.servers
            .retain(|(current, _), _| *current != credential);
    }
}

/// Failure from the optional rustls adapter.
/// Display/Debug omit provider text and peer identifiers; original variants/sources are retained.
pub enum RustlsError {
    /// The provider-neutral policy is structurally invalid.
    InvalidPolicy,
    /// No matching role/credential/trust configuration is registered.
    UnknownProfile,
    /// The registered profile is weaker than the requested policy.
    ProfileMismatch(&'static str),
    /// A client peer name is absent or invalid.
    InvalidPeerName,
    /// The monotonic handshake deadline elapsed.
    HandshakeTimeout,
    /// An input or output exceeds the configured per-call bound.
    Capacity,
    /// The operation is invalid in the current lifecycle state.
    InvalidState,
    /// Rustls rejected TLS input or configuration.
    Tls(::rustls::Error),
    /// Caller-buffer I/O failed.
    Io(io::Error),
}
impl fmt::Debug for RustlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidPolicy => "InvalidPolicy",
            Self::UnknownProfile => "UnknownProfile",
            Self::ProfileMismatch(_) => "ProfileMismatch([REDACTED])",
            Self::InvalidPeerName => "InvalidPeerName",
            Self::HandshakeTimeout => "HandshakeTimeout",
            Self::Capacity => "Capacity",
            Self::InvalidState => "InvalidState",
            Self::Tls(_) => "Tls([REDACTED])",
            Self::Io(_) => "Io([REDACTED])",
        })
    }
}

impl fmt::Display for RustlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy => formatter.write_str("invalid TLS policy"),
            Self::UnknownProfile => formatter.write_str("unknown TLS credential/trust profile"),
            Self::ProfileMismatch(_) => formatter.write_str("TLS profile mismatch"),
            Self::InvalidPeerName => formatter.write_str("missing or invalid TLS peer name"),
            Self::HandshakeTimeout => formatter.write_str("TLS handshake deadline elapsed"),
            Self::Capacity => formatter.write_str("TLS operation exceeds configured capacity"),
            Self::InvalidState => formatter.write_str("invalid TLS session state"),
            Self::Tls(_) => formatter.write_str("TLS provider refused"),
            Self::Io(_) => formatter.write_str("TLS buffer I/O failed"),
        }
    }
}

impl std::error::Error for RustlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<::rustls::Error> for RustlsError {
    fn from(error: ::rustls::Error) -> Self {
        Self::Tls(error)
    }
}

impl From<io::Error> for RustlsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One bounded in-memory rustls connection.
pub struct RustlsSession {
    connection: Connection,
    policy: TlsPolicy,
    profile: RustlsProfile,
    handshake_deadline_ms: u64,
    state: TlsState,
    channel_info: Option<TlsChannelInfo>,
    peer_closed: bool,
    local_closed: bool,
}

#[cfg(feature = "journal-evidence")]
impl RustlsSession {
    pub(crate) fn journal_tag(
        &self,
        server: bool,
        label: &'static [u8],
        context: &[u8; 32],
    ) -> Option<[u8; 32]> {
        if self.state != TlsState::Established
            || self.policy.peer_authentication != PeerAuthentication::Required
            || self.channel_info.as_ref()?.version != TlsVersion::Tls13
            || matches!(self.connection, Connection::Server(_)) != server
        {
            return None;
        }
        self.connection
            .export_keying_material([0; 32], label, Some(context))
            .ok()
    }
}

impl TlsProvider for RustlsProvider {
    type Session = RustlsSession;
    type Error = RustlsError;

    fn start(&mut self, config: TlsSessionConfig<'_>) -> Result<Self::Session, Self::Error> {
        if !config.policy.is_valid() {
            return Err(RustlsError::InvalidPolicy);
        }
        let key = (config.credential, config.trust_store);
        let (connection, profile) = match config.role {
            TlsRole::Client => {
                let registered = self.clients.get(&key).ok_or(RustlsError::UnknownProfile)?;
                validate_profile(config.policy, registered.properties)?;
                let name = config
                    .expected_peer_name
                    .ok_or(RustlsError::InvalidPeerName)?;
                let server_name = ServerName::try_from(name.to_owned())
                    .map_err(|_| RustlsError::InvalidPeerName)?;
                let connection = ClientConnection::new(registered.config.clone(), server_name)?;
                (Connection::Client(connection), registered.properties)
            }
            TlsRole::Server => {
                if config.expected_peer_name.is_some() {
                    return Err(RustlsError::InvalidPeerName);
                }
                let registered = self.servers.get(&key).ok_or(RustlsError::UnknownProfile)?;
                validate_profile(config.policy, registered.properties)?;
                let scoped = resumption::server_config(
                    &registered.config,
                    registered
                        .resumption_scope
                        .ok_or(::rustls::Error::FailedToGetRandomBytes)?,
                );
                let connection = ServerConnection::new(Arc::new(scoped))?;
                (Connection::Server(connection), registered.properties)
            }
        };
        let handshake_deadline_ms = config
            .started_at_ms
            .checked_add(config.policy.handshake_timeout_ms)
            .ok_or(RustlsError::InvalidPolicy)?;
        let mut session = RustlsSession {
            connection,
            policy: config.policy,
            profile,
            handshake_deadline_ms,
            state: TlsState::Handshaking,
            channel_info: None,
            peer_closed: false,
            local_closed: false,
        };
        session
            .connection
            .set_buffer_limit(Some(config.policy.max_ciphertext_octets));
        Ok(session)
    }
}

impl TlsSession for RustlsSession {
    type Error = RustlsError;

    fn state(&self) -> TlsState {
        self.state
    }

    fn receive(
        &mut self,
        now_ms: u64,
        ciphertext: &[u8],
        plaintext_output: &mut [u8],
        ciphertext_output: &mut [u8],
    ) -> Result<TlsProgress, Self::Error> {
        if self.state == TlsState::Closed {
            return Err(RustlsError::InvalidState);
        }
        if self.state == TlsState::Handshaking && now_ms >= self.handshake_deadline_ms {
            self.state = TlsState::Closed;
            return Err(RustlsError::HandshakeTimeout);
        }
        if ciphertext.len() > self.policy.max_ciphertext_octets {
            return Err(RustlsError::Capacity);
        }

        let mut peer_closed = false;
        let consumed = if ciphertext.is_empty() {
            0
        } else {
            let mut input = Cursor::new(ciphertext);
            let consumed = self.connection.read_tls(&mut input)?;
            let io_state = match self.connection.process_new_packets() {
                Ok(state) => state,
                Err(error) => {
                    self.state = TlsState::Closed;
                    return Err(error.into());
                }
            };
            peer_closed = io_state.peer_has_closed();
            consumed
        };
        self.finish_handshake()?;

        let plaintext_capacity = plaintext_output.len().min(self.policy.max_plaintext_octets);
        let plaintext_produced = match self
            .connection
            .reader()
            .read(&mut plaintext_output[..plaintext_capacity])
        {
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
            Err(error) => return Err(error.into()),
        };
        let ciphertext_produced = self.drain_ciphertext(ciphertext_output)?;
        self.peer_closed |= peer_closed;
        if self.peer_closed {
            self.state =
                if self.local_closed && plaintext_produced == 0 && !self.connection.wants_write() {
                    TlsState::Closed
                } else {
                    TlsState::Closing
                };
        }
        Ok(self.progress(consumed, plaintext_produced, ciphertext_produced))
    }

    fn send(
        &mut self,
        plaintext: &[u8],
        ciphertext_output: &mut [u8],
    ) -> Result<TlsProgress, Self::Error> {
        if self.state != TlsState::Established || plaintext.len() > self.policy.max_plaintext_octets
        {
            return Err(if self.state == TlsState::Established {
                RustlsError::Capacity
            } else {
                RustlsError::InvalidState
            });
        }
        let consumed = self.connection.writer().write(plaintext)?;
        let ciphertext_produced = self.drain_ciphertext(ciphertext_output)?;
        Ok(self.progress(consumed, 0, ciphertext_produced))
    }

    fn close(&mut self, ciphertext_output: &mut [u8]) -> Result<TlsProgress, Self::Error> {
        if self.state == TlsState::Closed {
            return Err(RustlsError::InvalidState);
        }
        if !self.local_closed {
            self.connection.send_close_notify();
            self.local_closed = true;
        }
        self.state = TlsState::Closing;
        let ciphertext_produced = self.drain_ciphertext(ciphertext_output)?;
        if self.peer_closed && !self.connection.wants_write() {
            self.state = TlsState::Closed;
        }
        Ok(self.progress(0, 0, ciphertext_produced))
    }

    fn peer_has_closed(&self) -> bool {
        self.peer_closed
    }

    fn channel_info(&self) -> Option<&TlsChannelInfo> {
        self.channel_info.as_ref()
    }
}

impl RustlsSession {
    fn finish_handshake(&mut self) -> Result<(), RustlsError> {
        if self.state != TlsState::Handshaking || self.connection.is_handshaking() {
            return Ok(());
        }
        let result = self.established_channel_info();
        match result {
            Ok(channel_info) => {
                self.channel_info = Some(channel_info);
                self.state = TlsState::Established;
                Ok(())
            }
            Err(error) => {
                self.state = TlsState::Closed;
                Err(error)
            }
        }
    }

    fn established_channel_info(&self) -> Result<TlsChannelInfo, RustlsError> {
        let resumed = self.connection.handshake_kind() == Some(HandshakeKind::Resumed);
        if resumed && self.policy.resumption == SessionResumption::Disabled {
            return Err(RustlsError::ProfileMismatch(
                "session resumption is forbidden",
            ));
        }
        let version = match self.connection.protocol_version() {
            Some(::rustls::ProtocolVersion::TLSv1_2) => TlsVersion::Tls12,
            Some(::rustls::ProtocolVersion::TLSv1_3) => TlsVersion::Tls13,
            _ => {
                return Err(RustlsError::ProfileMismatch(
                    "unsupported negotiated version",
                ));
            }
        };
        if !self.policy.versions.contains(version) {
            return Err(RustlsError::ProfileMismatch(
                "negotiated version is forbidden",
            ));
        }
        let leaf = self
            .connection
            .peer_certificates()
            .and_then(|chain| chain.first());
        if self.policy.peer_authentication == PeerAuthentication::Required && leaf.is_none() {
            return Err(RustlsError::ProfileMismatch("peer certificate is absent"));
        }
        let fingerprint = leaf.map_or_else(Vec::new, |certificate| {
            Sha256::digest(certificate.as_ref()).to_vec()
        });
        let mut principal = String::from("sha256:");
        for byte in &fingerprint {
            let _ = write!(principal, "{byte:02x}");
        }
        let cipher_suite = u16::from_be_bytes(
            self.connection
                .negotiated_cipher_suite()
                .ok_or(RustlsError::ProfileMismatch("cipher suite is unavailable"))?
                .suite()
                .to_array(),
        );
        Ok(TlsChannelInfo {
            version,
            cipher_suite,
            resumed,
            revocation_checked: self.profile.revocation_checked,
            peer_identity: ValidatedPeerIdentity {
                principal,
                certificate_fingerprint: fingerprint,
                generation: self.profile.generation,
            },
            generation: self.profile.generation,
        })
    }

    fn drain_ciphertext(&mut self, output: &mut [u8]) -> Result<usize, RustlsError> {
        let capacity = output.len().min(self.policy.max_ciphertext_octets);
        let mut cursor = Cursor::new(&mut output[..capacity]);
        Ok(self.connection.write_tls(&mut cursor)?)
    }

    fn progress(
        &self,
        consumed: usize,
        plaintext_produced: usize,
        ciphertext_produced: usize,
    ) -> TlsProgress {
        TlsProgress {
            consumed,
            plaintext_produced,
            ciphertext_produced,
            wants_read: self.connection.wants_read(),
            wants_write: self.connection.wants_write(),
        }
    }
}

fn validate_profile(policy: TlsPolicy, profile: RustlsProfile) -> Result<(), RustlsError> {
    if policy.peer_authentication == PeerAuthentication::Required
        && profile.peer_authentication != PeerAuthentication::Required
    {
        return Err(RustlsError::ProfileMismatch(
            "mutual authentication is not configured",
        ));
    }
    if policy.revocation == RevocationPolicy::Required && !profile.revocation_checked {
        return Err(RustlsError::ProfileMismatch(
            "required revocation checking is not configured",
        ));
    }
    if policy.resumption == SessionResumption::Disabled
        && profile.resumption != SessionResumption::Disabled
    {
        return Err(RustlsError::ProfileMismatch(
            "session resumption is not disabled",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    mod negative;
    mod pki;
    mod rotation;
    #[cfg(feature = "stream")]
    mod stream;
    use ::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use ::rustls::server::WebPkiClientVerifier;
    use ::rustls::{RootCertStore, version};
    use rcgen::{CertifiedKey, generate_simple_self_signed};

    fn handles() -> (CredentialHandle, TrustStoreHandle, CertificateGeneration) {
        (
            CredentialHandle::new(1).expect("credential"),
            TrustStoreHandle::new(1).expect("trust"),
            CertificateGeneration::new(1).expect("generation"),
        )
    }

    fn provider() -> RustlsProvider {
        provider_with_version(&version::TLS13)
    }

    fn provider_with_version(
        version: &'static ::rustls::SupportedProtocolVersion,
    ) -> RustlsProvider {
        provider_with_certificate(
            version,
            generate_simple_self_signed(["ied.test".to_owned()]).expect("certificate"),
        )
    }

    fn provider_with_certificate(
        version: &'static ::rustls::SupportedProtocolVersion,
        CertifiedKey { cert, signing_key }: CertifiedKey<rcgen::KeyPair>,
    ) -> RustlsProvider {
        let certificate = cert.der().clone();
        let private_key: PrivateKeyDer<'static> =
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
        let mut roots = RootCertStore::empty();
        roots.add(certificate.clone()).expect("root");
        let crypto = Arc::new(::rustls::crypto::ring::default_provider());

        let mut client = ClientConfig::builder_with_provider(crypto.clone())
            .with_protocol_versions(&[version])
            .expect("versions")
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(vec![certificate.clone()], private_key.clone_key())
            .expect("client config");
        client.resumption = ::rustls::client::Resumption::disabled();

        let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), crypto.clone())
            .build()
            .expect("client verifier");
        let mut server = ServerConfig::builder_with_provider(crypto)
            .with_protocol_versions(&[version])
            .expect("versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![certificate], private_key)
            .expect("server config");
        server.session_storage = Arc::new(::rustls::server::NoServerSessionStorage {});
        server.send_tls13_tickets = 0;

        let (credential, trust_store, generation) = handles();
        let properties = RustlsProfile {
            generation,
            peer_authentication: PeerAuthentication::Required,
            revocation_checked: false,
            resumption: SessionResumption::Disabled,
        };
        let mut provider = RustlsProvider::new();
        provider.register_client(credential, trust_store, Arc::new(client), properties);
        provider.register_server(credential, trust_store, Arc::new(server), properties);
        provider
    }

    fn policy() -> TlsPolicy {
        TlsPolicy {
            versions: crate::tls::TlsVersions::tls13_only(),
            revocation: RevocationPolicy::BestEffort,
            max_plaintext_octets: 16 * 1024,
            max_ciphertext_octets: 64 * 1024,
            ..TlsPolicy::default()
        }
    }

    fn session_config(role: TlsRole) -> TlsSessionConfig<'static> {
        let (credential, trust_store, _) = handles();
        TlsSessionConfig {
            role,
            policy: policy(),
            credential,
            trust_store,
            expected_peer_name: (role == TlsRole::Client).then_some("ied.test"),
            started_at_ms: 0,
        }
    }

    #[test]
    fn completes_mutual_tls_and_transfers_plaintext() {
        let mut provider = provider();
        let mut client = provider
            .start(session_config(TlsRole::Client))
            .expect("client");
        let mut server = provider
            .start(session_config(TlsRole::Server))
            .expect("server");
        let mut client_wire = vec![0; 64 * 1024];
        let mut server_wire = vec![0; 64 * 1024];
        let mut plaintext = vec![0; 16 * 1024];

        let mut client_wire_len = client
            .receive(1, &[], &mut plaintext, &mut client_wire)
            .expect("client hello")
            .ciphertext_produced;
        for _ in 0..8 {
            let server_step = server
                .receive(
                    1,
                    &client_wire[..client_wire_len],
                    &mut plaintext,
                    &mut server_wire,
                )
                .expect("server step");
            client_wire_len = client
                .receive(
                    1,
                    &server_wire[..server_step.ciphertext_produced],
                    &mut plaintext,
                    &mut client_wire,
                )
                .expect("client response")
                .ciphertext_produced;
            if client.state() == TlsState::Established && server.state() == TlsState::Established {
                break;
            }
        }
        assert_eq!(client.state(), TlsState::Established);
        assert_eq!(server.state(), TlsState::Established);
        assert!(client.channel_info().is_some());
        assert!(server.channel_info().is_some());

        let sent = client
            .send(b"mms", &mut client_wire)
            .expect("protected write");
        let received = server
            .receive(
                2,
                &client_wire[..sent.ciphertext_produced],
                &mut plaintext,
                &mut server_wire,
            )
            .expect("protected read");
        assert_eq!(&plaintext[..received.plaintext_produced], b"mms");
    }

    #[test]
    fn refuses_weaker_registered_profile() {
        let mut provider = provider();
        let mut config = session_config(TlsRole::Client);
        config.policy.revocation = RevocationPolicy::Required;
        assert!(matches!(
            provider.start(config),
            Err(RustlsError::ProfileMismatch(_))
        ));
    }

    #[test]
    fn enforces_computed_handshake_deadline() {
        let mut provider = provider();
        let mut overflow = session_config(TlsRole::Client);
        overflow.started_at_ms = u64::MAX;
        assert!(matches!(
            provider.start(overflow),
            Err(RustlsError::InvalidPolicy)
        ));

        let mut session = provider
            .start(session_config(TlsRole::Client))
            .expect("session");
        let mut plaintext = [0; 16];
        let mut ciphertext = [0; 16];
        assert!(matches!(
            session.receive(
                policy().handshake_timeout_ms,
                &[],
                &mut plaintext,
                &mut ciphertext
            ),
            Err(RustlsError::HandshakeTimeout)
        ));
        assert_eq!(session.state(), TlsState::Closed);
    }
}
