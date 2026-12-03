//! Local failure/lifecycle regressions for the optional TLS adapter.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0. Verification: `PROVISIONAL`.
//! These exercise rustls 0.23.42, not independent IEC interoperability.

use super::*;
use crate::tls::TlsVersions;

pub(super) fn enable_resumption(provider: &mut RustlsProvider, declared: SessionResumption) {
    let (credential, trust, _) = handles();
    let client = provider
        .clients
        .get_mut(&(credential, trust))
        .expect("client profile");
    Arc::make_mut(&mut client.config).resumption =
        ::rustls::client::Resumption::in_memory_sessions(32);
    client.properties.resumption = declared;
    let server = provider
        .servers
        .get_mut(&(credential, trust))
        .expect("server profile");
    let config = Arc::make_mut(&mut server.config);
    config.session_storage = ::rustls::server::ServerSessionMemoryCache::new(32);
    config.send_tls13_tickets = 2;
    server.properties.resumption = declared;
}

pub(super) fn resumable_pair(provider: &mut RustlsProvider) -> (RustlsSession, RustlsSession) {
    let mut client = config(TlsRole::Client);
    client.policy.resumption = SessionResumption::Enabled;
    let mut server = config(TlsRole::Server);
    server.policy.resumption = SessionResumption::Enabled;
    (
        provider.start(client).expect("client"),
        provider.start(server).expect("server"),
    )
}

#[test]
fn enabled_resumption_reuses_session_within_generation() {
    for version in [&version::TLS12, &version::TLS13] {
        let mut provider = provider_with_version(version);
        enable_resumption(&mut provider, SessionResumption::Enabled);
        let (mut client, mut server) = resumable_pair(&mut provider);
        handshake(&mut client, &mut server).expect("full handshake");
        assert!(!client.channel_info().expect("full").resumed);
        let (mut client, mut server) = resumable_pair(&mut provider);
        handshake(&mut client, &mut server).expect("resumed handshake");
        assert!(client.channel_info().expect("resumed client").resumed);
        assert!(server.channel_info().expect("resumed server").resumed);
    }
}

#[test]
fn actual_resumption_is_rejected_when_profile_incorrectly_declares_it_disabled() {
    for version in [&version::TLS12, &version::TLS13] {
        for rejecting_role in [TlsRole::Client, TlsRole::Server] {
            let mut provider = provider_with_version(version);
            enable_resumption(&mut provider, SessionResumption::Disabled);
            let (mut client, mut server) = pair(&mut provider);
            handshake(&mut client, &mut server).expect("first full handshake");
            let request = |role| {
                let mut request = config(role);
                if role != rejecting_role {
                    request.policy.resumption = SessionResumption::Enabled;
                }
                request
            };
            let mut client = provider.start(request(TlsRole::Client)).expect("client");
            let mut server = provider.start(request(TlsRole::Server)).expect("server");
            let error =
                handshake(&mut client, &mut server).expect_err("resumption must be refused");
            assert_eq!(error.0, rejecting_role);
            assert!(matches!(
                error.1,
                RustlsError::ProfileMismatch("session resumption is forbidden")
            ));
            let rejected = match error.0 {
                TlsRole::Client => &mut client,
                TlsRole::Server => &mut server,
            };
            assert!(rejected.channel_info().is_none());
            assert_terminal(rejected);
        }
    }
}

#[test]
fn replacing_and_removing_profiles_preserves_existing_session_generation() {
    let mut provider = provider();
    let (mut old_client, mut old_server) = pair(&mut provider);
    handshake(&mut old_client, &mut old_server).expect("old handshake");
    let old_info = old_client.channel_info().expect("old metadata").clone();
    let (credential, trust, _) = handles();
    let generation = CertificateGeneration::new(2).expect("generation");
    let replacement = provider_with_version(&version::TLS13);
    let mut client = replacement.clients[&(credential, trust)].clone();
    let mut server = replacement.servers[&(credential, trust)].clone();
    client.properties.generation = generation;
    server.properties.generation = generation;
    provider.register_client(credential, trust, client.config, client.properties);
    provider.register_server(credential, trust, server.config, server.properties);
    let (mut new_client, mut new_server) = pair(&mut provider);
    handshake(&mut new_client, &mut new_server).expect("new handshake");
    let info = new_client.channel_info().expect("new metadata");
    assert_eq!(info.generation, generation);
    assert_ne!(
        info.peer_identity.certificate_fingerprint,
        old_info.peer_identity.certificate_fingerprint
    );
    assert_eq!(
        old_client.channel_info().expect("old metadata").generation,
        old_info.generation
    );
    provider.remove_credential(credential);
    for role in [TlsRole::Client, TlsRole::Server] {
        assert!(matches!(
            provider.start(config(role)),
            Err(RustlsError::UnknownProfile)
        ));
    }
    for (client, server) in [
        (&mut old_client, &mut old_server),
        (&mut new_client, &mut new_server),
    ] {
        let mut wire = [0; 128];
        let mut plaintext = [0; 128];
        let sent = client
            .send(b"still-active", &mut wire)
            .expect("existing session");
        let received = server
            .receive(
                2,
                &wire[..sent.ciphertext_produced],
                &mut plaintext,
                &mut [0; 128],
            )
            .expect("existing peer");
        assert_eq!(&plaintext[..received.plaintext_produced], b"still-active");
    }
}

#[derive(Debug)]
pub(super) struct CertificateClock;

impl ::rustls::time_provider::TimeProvider for CertificateClock {
    fn current_time(&self) -> Option<::rustls::pki_types::UnixTime> {
        let seconds = u64::try_from(rcgen::date_time_ymd(2026, 1, 1).unix_timestamp()).ok()?;
        Some(::rustls::pki_types::UnixTime::since_unix_epoch(
            std::time::Duration::from_secs(seconds),
        ))
    }
}

#[test]
fn expired_and_future_certificates_are_rejected_with_fixed_wall_clock() {
    for version in [&version::TLS12, &version::TLS13] {
        for (start, end, expired) in [(2020, 2025, true), (2030, 2040, false)] {
            let mut params =
                rcgen::CertificateParams::new(vec!["ied.test".to_owned()]).expect("params");
            params.not_before = rcgen::date_time_ymd(start, 1, 1);
            params.not_after = rcgen::date_time_ymd(end, 1, 1);
            let signing_key = rcgen::KeyPair::generate().expect("key");
            let cert = params.self_signed(&signing_key).expect("certificate");
            let mut provider =
                provider_with_certificate(version, CertifiedKey { cert, signing_key });
            let (credential, trust, _) = handles();
            let registered = provider
                .clients
                .get_mut(&(credential, trust))
                .expect("profile");
            Arc::make_mut(&mut registered.config).time_provider = Arc::new(CertificateClock);
            let (mut client, mut server) = pair(&mut provider);
            let Err((
                TlsRole::Client,
                RustlsError::Tls(::rustls::Error::InvalidCertificate(error)),
            )) = handshake(&mut client, &mut server)
            else {
                panic!("expected client certificate validity rejection");
            };
            if expired {
                assert!(matches!(
                    error,
                    CertificateError::Expired | CertificateError::ExpiredContext { .. }
                ));
            } else {
                assert!(matches!(
                    error,
                    CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
                ));
            }
            assert!(client.channel_info().is_none());
            assert_terminal(&mut client);
        }
    }
}

#[test]
fn queued_plaintext_survives_empty_output_and_small_receive_buffers() {
    for version in [&version::TLS12, &version::TLS13] {
        let (mut client, mut server) = pair(&mut provider_with_version(version));
        handshake(&mut client, &mut server).expect("handshake");
        let message = b"bounded-buffer-retry";
        let sent = client.send(message, &mut []).expect("queue");
        assert_eq!(sent.consumed, message.len());
        assert_eq!(sent.ciphertext_produced, 0);
        assert!(sent.wants_write);
        let mut ciphertext = Vec::new();
        for _ in 0..128 {
            let mut one = [0; 1];
            let step = client.receive(2, &[], &mut [], &mut one).expect("drain");
            ciphertext.extend_from_slice(&one[..step.ciphertext_produced]);
            if !step.wants_write {
                break;
            }
        }
        assert!(!client.connection.wants_write());
        let step = server
            .receive(2, &ciphertext, &mut [], &mut [])
            .expect("buffer record");
        assert_eq!(step.consumed, ciphertext.len());
        assert_eq!(step.plaintext_produced, 0);
        let mut received = Vec::new();
        for _ in 0..message.len() {
            let mut one = [0; 1];
            let step = server
                .receive(2, &[], &mut one, &mut [])
                .expect("drain plaintext");
            received.extend_from_slice(&one[..step.plaintext_produced]);
        }
        assert_eq!(received, message);
    }
}

use ::rustls::CertificateError;

pub(super) fn config(role: TlsRole) -> TlsSessionConfig<'static> {
    let mut config = session_config(role);
    config.policy.versions = TlsVersions::tls12_and_13();
    config
}

fn pair(provider: &mut RustlsProvider) -> (RustlsSession, RustlsSession) {
    (
        provider.start(config(TlsRole::Client)).expect("client"),
        provider.start(config(TlsRole::Server)).expect("server"),
    )
}

pub(super) fn handshake(
    client: &mut RustlsSession,
    server: &mut RustlsSession,
) -> Result<(), (TlsRole, RustlsError)> {
    let mut client_wire = vec![0; 64 * 1024];
    let mut server_wire = vec![0; 64 * 1024];
    let mut plaintext = vec![0; 16 * 1024];
    let mut pending = client
        .receive(1, &[], &mut plaintext, &mut client_wire)
        .map_err(|error| (TlsRole::Client, error))?
        .ciphertext_produced;
    for _ in 0..16 {
        let step = server
            .receive(1, &client_wire[..pending], &mut plaintext, &mut server_wire)
            .map_err(|error| (TlsRole::Server, error))?;
        assert_eq!(step.consumed, pending);
        assert_eq!(step.plaintext_produced, 0);
        let response = client
            .receive(
                1,
                &server_wire[..step.ciphertext_produced],
                &mut plaintext,
                &mut client_wire,
            )
            .map_err(|error| (TlsRole::Client, error))?;
        assert_eq!(response.consumed, step.ciphertext_produced);
        assert_eq!(response.plaintext_produced, 0);
        pending = response.ciphertext_produced;
        if client.state() == TlsState::Established
            && server.state() == TlsState::Established
            && pending == 0
        {
            return Ok(());
        }
    }
    panic!("bounded handshake did not finish");
}

pub(super) fn assert_terminal(session: &mut RustlsSession) {
    assert_eq!(session.state(), TlsState::Closed);
    assert!(matches!(
        session.send(b"forbidden", &mut [0; 64]),
        Err(RustlsError::InvalidState)
    ));
    assert!(matches!(
        session.receive(2, &[], &mut [0; 64], &mut [0; 64]),
        Err(RustlsError::InvalidState)
    ));
}

#[test]
fn both_versions_transfer_fragmented_records_and_close_with_tiny_buffers() {
    for (version, expected) in [
        (&version::TLS12, TlsVersion::Tls12),
        (&version::TLS13, TlsVersion::Tls13),
    ] {
        let (mut client, mut server) = pair(&mut provider_with_version(version));
        handshake(&mut client, &mut server).expect("handshake");
        assert_eq!(client.channel_info().expect("metadata").version, expected);
        assert_eq!(server.channel_info().expect("metadata").version, expected);
        let mut wire = [0; 128];
        let sent = client.send(b"mms-value", &mut wire).expect("send");
        assert_eq!(sent.consumed, 9);
        let mut received = Vec::new();
        for byte in &wire[..sent.ciphertext_produced] {
            let mut plaintext = [0; 128];
            let step = server
                .receive(2, &[*byte], &mut plaintext, &mut [0; 128])
                .expect("fragment");
            assert_eq!(step.consumed, 1);
            received.extend_from_slice(&plaintext[..step.plaintext_produced]);
        }
        assert_eq!(received, b"mms-value");
        let mut close_wire = Vec::new();
        for _ in 0..128 {
            let mut one = [0; 1];
            let step = client.close(&mut one).expect("close fragment");
            close_wire.extend_from_slice(&one[..step.ciphertext_produced]);
            if !step.wants_write {
                break;
            }
        }
        assert_eq!(client.state(), TlsState::Closing);
        assert!(!client.peer_has_closed());
        server
            .receive(3, &close_wire, &mut [0; 64], &mut wire)
            .expect("peer close");
        assert_eq!(server.state(), TlsState::Closing);
        assert!(matches!(
            server.send(b"late", &mut wire),
            Err(RustlsError::InvalidState)
        ));
        let reply = server.close(&mut wire).expect("close reply");
        assert_terminal(&mut server);
        client
            .receive(
                4,
                &wire[..reply.ciphertext_produced],
                &mut [0; 64],
                &mut [0; 128],
            )
            .expect("close response");
        assert!(client.peer_has_closed());
        assert_terminal(&mut client);
    }
}

#[test]
fn wrong_peer_name_closes_without_exposing_identity() {
    for version in [&version::TLS12, &version::TLS13] {
        let mut provider = provider_with_version(version);
        let mut wrong = config(TlsRole::Client);
        wrong.expected_peer_name = Some("wrong.test");
        let mut client = provider.start(wrong).expect("client");
        let mut server = provider.start(config(TlsRole::Server)).expect("server");
        assert!(matches!(
            handshake(&mut client, &mut server),
            Err((
                TlsRole::Client,
                RustlsError::Tls(::rustls::Error::InvalidCertificate(
                    CertificateError::NotValidForName
                        | CertificateError::NotValidForNameContext { .. }
                ))
            ))
        ));
        assert!(client.channel_info().is_none());
        assert_terminal(&mut client);
    }
}

#[test]
fn untrusted_server_certificate_is_rejected() {
    for version in [&version::TLS12, &version::TLS13] {
        let mut client = provider_with_version(version)
            .start(config(TlsRole::Client))
            .expect("client");
        let mut params =
            rcgen::CertificateParams::new(vec!["ied.test".to_owned()]).expect("params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "untrusted issuer");
        let signing_key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&signing_key).expect("certificate");
        let mut server = provider_with_certificate(version, CertifiedKey { cert, signing_key })
            .start(config(TlsRole::Server))
            .expect("server");
        assert!(matches!(
            handshake(&mut client, &mut server),
            Err((
                TlsRole::Client,
                RustlsError::Tls(::rustls::Error::InvalidCertificate(
                    CertificateError::UnknownIssuer
                ))
            ))
        ));
        assert!(client.channel_info().is_none());
        assert_terminal(&mut client);
    }
}

#[test]
fn missing_client_certificate_is_rejected_by_mutual_tls_server() {
    for version in [&version::TLS12, &version::TLS13] {
        let mut provider = provider_with_version(version);
        let (credential, trust, _) = handles();
        let client = provider
            .clients
            .get_mut(&(credential, trust))
            .expect("profile");
        // Reuse a public no-client-auth configuration's resolver, retaining the trusted server CA.
        let no_auth = ClientConfig::builder_with_provider(Arc::new(
            ::rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[version])
        .expect("versions")
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
        Arc::make_mut(&mut client.config).client_auth_cert_resolver =
            no_auth.client_auth_cert_resolver;
        let (mut client, mut server) = pair(&mut provider);
        assert!(matches!(
            handshake(&mut client, &mut server),
            Err((
                TlsRole::Server,
                RustlsError::Tls(::rustls::Error::NoCertificatesPresented)
            ))
        ));
        assert!(server.channel_info().is_none());
        assert_terminal(&mut server);
    }
}

#[test]
fn negotiated_version_outside_policy_is_rejected() {
    for (version, forbidden_policy) in [
        (&version::TLS12, TlsVersions::tls13_only()),
        (&version::TLS13, TlsVersions::tls12_only()),
    ] {
        let mut provider = provider_with_version(version);
        let mut request = config(TlsRole::Client);
        request.policy.versions = forbidden_policy;
        let mut client = provider.start(request).expect("client");
        let mut server = provider.start(config(TlsRole::Server)).expect("server");
        assert!(matches!(
            handshake(&mut client, &mut server),
            Err((
                TlsRole::Client,
                RustlsError::ProfileMismatch("negotiated version is forbidden")
            ))
        ));
        assert!(client.channel_info().is_none());
        assert_terminal(&mut client);
    }
}

#[test]
fn capacity_rejection_preserves_session_and_caller_output() {
    let (mut client, mut server) = pair(&mut provider());
    let mut plaintext = [0xa5; 64];
    let mut wire = [0x5a; 128];
    assert!(matches!(
        server.receive(
            1,
            &vec![0; policy().max_ciphertext_octets + 1],
            &mut plaintext,
            &mut wire
        ),
        Err(RustlsError::Capacity)
    ));
    assert_eq!(server.state(), TlsState::Handshaking);
    assert_eq!(plaintext, [0xa5; 64]);
    assert_eq!(wire, [0x5a; 128]);
    handshake(&mut client, &mut server).expect("recoverable handshake");
    assert!(matches!(
        client.send(&vec![0; policy().max_plaintext_octets + 1], &mut wire),
        Err(RustlsError::Capacity)
    ));
    assert_eq!(wire, [0x5a; 128]);
    let sent = client.send(b"after-limit", &mut wire).expect("valid send");
    let got = server
        .receive(
            2,
            &wire[..sent.ciphertext_produced],
            &mut plaintext,
            &mut [0; 128],
        )
        .expect("valid receive");
    assert_eq!(&plaintext[..got.plaintext_produced], b"after-limit");
}

#[test]
fn malformed_input_and_corrupted_records_fail_closed() {
    let mut server = provider().start(config(TlsRole::Server)).expect("server");
    assert!(matches!(
        server.receive(1, b"GET / HTTP/1.0\r\n\r\n", &mut [0; 128], &mut [0; 128]),
        Err(RustlsError::Tls(_))
    ));
    assert_terminal(&mut server);
    for version in [&version::TLS12, &version::TLS13] {
        let (mut client, mut server) = pair(&mut provider_with_version(version));
        handshake(&mut client, &mut server).expect("handshake");
        let mut wire = [0; 128];
        let sent = client.send(b"integrity", &mut wire).expect("send");
        wire[sent.ciphertext_produced - 1] ^= 1;
        let mut plaintext = [0xa5; 128];
        assert!(matches!(
            server.receive(
                2,
                &wire[..sent.ciphertext_produced],
                &mut plaintext,
                &mut [0; 128]
            ),
            Err(RustlsError::Tls(::rustls::Error::DecryptError))
        ));
        assert_eq!(plaintext, [0xa5; 128]);
        assert_terminal(&mut server);
    }
}
