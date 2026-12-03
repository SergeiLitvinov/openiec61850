//! TLS resumption scope across server credential/trust/generation changes.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0. Verification: `PROVISIONAL`.

use super::negative::{config, enable_resumption, handshake, resumable_pair};
use super::*;

#[derive(Clone, Copy)]
enum Changed {
    Credential,
    Trust,
    Generation,
}

#[derive(Debug)]
struct AdvancingClock(std::sync::atomic::AtomicU64);

impl ::rustls::time_provider::TimeProvider for AdvancingClock {
    fn current_time(&self) -> Option<::rustls::pki_types::UnixTime> {
        Some(::rustls::pki_types::UnixTime::since_unix_epoch(
            std::time::Duration::from_secs(self.0.load(std::sync::atomic::Ordering::Relaxed)),
        ))
    }
}

#[test]
fn reregistered_client_revalidates_certificate_expiring_after_cached_handshake() {
    for version in [&version::TLS12, &version::TLS13] {
        let expires = rcgen::date_time_ymd(2026, 1, 2);
        let seconds = u64::try_from(expires.unix_timestamp()).expect("seconds");
        let clock = Arc::new(AdvancingClock(std::sync::atomic::AtomicU64::new(
            seconds - 30,
        )));
        let mut params =
            rcgen::CertificateParams::new(vec!["ied.test".to_owned()]).expect("params");
        params.not_before = rcgen::date_time_ymd(2025, 1, 1);
        params.not_after = expires;
        let signing_key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&signing_key).expect("cert");
        let mut provider = provider_with_certificate(version, CertifiedKey { cert, signing_key });
        enable_resumption(&mut provider, SessionResumption::Enabled);
        let (credential, trust, _) = handles();
        let client = provider
            .clients
            .get_mut(&(credential, trust))
            .expect("profile");
        Arc::make_mut(&mut client.config).time_provider = clock.clone();
        let server = provider
            .servers
            .get_mut(&(credential, trust))
            .expect("server profile");
        Arc::make_mut(&mut server.config).time_provider = Arc::new(AdvancingClock(
            std::sync::atomic::AtomicU64::new(seconds - 30),
        ));
        let (mut client, mut server) = resumable_pair(&mut provider);
        handshake(&mut client, &mut server).expect("valid certificate");
        let (mut client, mut server) = resumable_pair(&mut provider);
        handshake(&mut client, &mut server).expect("cache established");
        assert!(client.channel_info().expect("metadata").resumed);

        // Only 60 seconds pass: cached tickets remain young, but the certificate has expired.
        clock
            .0
            .store(seconds + 30, std::sync::atomic::Ordering::Relaxed);
        let previous = provider.clients[&(credential, trust)].clone();
        provider.register_client(credential, trust, previous.config, previous.properties);
        let (mut client, mut server) = resumable_pair(&mut provider);
        assert!(matches!(
            handshake(&mut client, &mut server),
            Err((
                TlsRole::Client,
                RustlsError::Tls(::rustls::Error::InvalidCertificate(
                    ::rustls::CertificateError::Expired
                        | ::rustls::CertificateError::ExpiredContext { .. }
                ))
            ))
        ));
        assert!(client.channel_info().is_none());
        super::negative::assert_terminal(&mut client);
    }
}

#[test]
fn client_registration_rejects_old_cache_but_resumes_within_new_registration() {
    for version in [&version::TLS12, &version::TLS13] {
        for stateless in [false, true] {
            for changed in [
                Some(Changed::Credential),
                Some(Changed::Trust),
                Some(Changed::Generation),
                None,
            ] {
                let mut provider = provider_with_version(version);
                enable_resumption(&mut provider, SessionResumption::Enabled);
                let (credential, trust, _) = handles();
                if stateless {
                    let server = provider
                        .servers
                        .get_mut(&(credential, trust))
                        .expect("profile");
                    let config = Arc::make_mut(&mut server.config);
                    config.ticketer = ::rustls::crypto::ring::Ticketer::new().expect("ticketer");
                    config.session_storage = Arc::new(::rustls::server::NoServerSessionStorage {});
                }
                let (mut client, mut server) = resumable_pair(&mut provider);
                handshake(&mut client, &mut server).expect("initial handshake");
                let (mut client, mut server) = resumable_pair(&mut provider);
                handshake(&mut client, &mut server).expect("same registration");
                assert!(client.channel_info().expect("metadata").resumed);

                let mut previous = provider.clients[&(credential, trust)].clone();
                let mut request = config(TlsRole::Client);
                request.policy.resumption = SessionResumption::Enabled;
                match changed {
                    Some(Changed::Credential) => {
                        request.credential = CredentialHandle::new(2).expect("credential");
                    }
                    Some(Changed::Trust) => {
                        request.trust_store = TrustStoreHandle::new(2).expect("trust");
                    }
                    Some(Changed::Generation) => {
                        previous.properties.generation =
                            CertificateGeneration::new(2).expect("generation");
                    }
                    None => {}
                }
                // Same verifier, underlying resolver and populated client cache are intentionally shared.
                provider.register_client(
                    request.credential,
                    request.trust_store,
                    previous.config,
                    previous.properties,
                );
                let mut server_request = config(TlsRole::Server);
                server_request.policy.resumption = SessionResumption::Enabled;
                let mut client = provider.start(request).expect("new client");
                let mut server = provider.start(server_request).expect("server");
                handshake(&mut client, &mut server).expect("full revalidation");
                assert!(!client.channel_info().expect("metadata").resumed);
                assert!(!server.channel_info().expect("metadata").resumed);
                assert_eq!(
                    client.channel_info().expect("metadata").generation,
                    previous.properties.generation
                );

                let mut client = provider.start(request).expect("next client");
                let mut server = provider.start(server_request).expect("next server");
                handshake(&mut client, &mut server).expect("new registration resumption");
                assert!(client.channel_info().expect("metadata").resumed);
                assert!(server.channel_info().expect("metadata").resumed);
            }
        }
    }
}

#[test]
fn old_resumption_state_cannot_cross_server_profile_scope() {
    for version in [&version::TLS12, &version::TLS13] {
        for stateless in [false, true] {
            for changed in [Changed::Credential, Changed::Trust, Changed::Generation] {
                let mut provider = provider_with_version(version);
                enable_resumption(&mut provider, SessionResumption::Enabled);
                let (credential, trust, _) = handles();
                if stateless {
                    let server = provider
                        .servers
                        .get_mut(&(credential, trust))
                        .expect("profile");
                    let config = Arc::make_mut(&mut server.config);
                    config.ticketer = ::rustls::crypto::ring::Ticketer::new().expect("ticketer");
                    config.session_storage = Arc::new(::rustls::server::NoServerSessionStorage {});
                }
                let (mut client, mut server) = resumable_pair(&mut provider);
                handshake(&mut client, &mut server).expect("initial handshake");
                // Prove this exact cache/ticketer setup really resumes before testing isolation.
                let (mut client, mut server) = resumable_pair(&mut provider);
                handshake(&mut client, &mut server).expect("same scope handshake");
                assert!(server.channel_info().expect("metadata").resumed);

                let mut previous = provider.servers[&(credential, trust)].clone();
                let mut next = config(TlsRole::Server);
                next.policy.resumption = SessionResumption::Enabled;
                match changed {
                    Changed::Credential => {
                        next.credential = CredentialHandle::new(2).expect("credential");
                    }
                    Changed::Trust => next.trust_store = TrustStoreHandle::new(2).expect("trust"),
                    Changed::Generation => {
                        previous.properties.generation =
                            CertificateGeneration::new(2).expect("generation");
                    }
                }
                // Reuse the same config including old ticket keys and session storage.
                provider.register_server(
                    next.credential,
                    next.trust_store,
                    previous.config,
                    previous.properties,
                );
                let mut request = config(TlsRole::Client);
                request.policy.resumption = SessionResumption::Enabled;
                let mut client = provider.start(request).expect("client");
                let mut server = provider.start(next).expect("server");
                handshake(&mut client, &mut server).expect("old scope forces full handshake");
                assert!(!server.channel_info().expect("metadata").resumed);
                assert!(!client.channel_info().expect("metadata").resumed);

                // The full handshake creates new state usable only in the new scope.
                let mut client = provider.start(request).expect("fresh client");
                let mut server = provider.start(next).expect("fresh server");
                handshake(&mut client, &mut server).expect("resumption in new scope");
                assert!(server.channel_info().expect("metadata").resumed);
                assert!(client.channel_info().expect("metadata").resumed);
                assert_eq!(
                    server.channel_info().expect("metadata").generation,
                    previous.properties.generation
                );
            }
        }
    }
}
