//! Local certificate-chain and CRL verification through complete TLS handshakes.
//!
//! Standard baseline: IEC 62351-3:2023, Edition 2.0. Verification: `PROVISIONAL`.
//! Generated fixtures test the pinned backend, not a production PKI or IEC conformance.

use super::negative::{CertificateClock, assert_terminal, config, handshake};
use super::*;
use ::rustls::CertificateError;
use ::rustls::client::WebPkiServerVerifier;
use ::rustls::pki_types::{CertificateDer, CertificateRevocationListDer};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SerialNumber, date_time_ymd,
};

#[derive(Clone, Copy)]
enum ClientCase {
    Valid,
    Untrusted,
    Expired,
    Future,
    WrongPurpose,
    BadSignature,
}

#[derive(Clone, Copy)]
enum CrlCase {
    Current,
    Revoked(u64),
    Expired,
    BadSignature,
}

struct Fixture {
    roots: RootCertStore,
    client: CertificateDer<'static>,
    client_key: PrivateKeyDer<'static>,
    server: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    crl: CertificateRevocationListDer<'static>,
    intermediate: Option<CertificateDer<'static>>,
    root_crl: Option<CertificateRevocationListDer<'static>>,
    issuer: Issuer<'static, KeyPair>,
}

fn leaf_params(serial: u64, purpose: ExtendedKeyUsagePurpose) -> CertificateParams {
    let mut params = CertificateParams::new(vec!["ied.test".to_owned()]).expect("leaf params");
    params.serial_number = Some(SerialNumber::from(serial));
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(2040, 1, 1);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![purpose];
    params
}

fn key(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(key.serialize_der()).into()
}

fn fixture(client_case: ClientCase, crl_case: CrlCase) -> Fixture {
    chain_fixture(client_case, crl_case, None)
}

fn chain_fixture(
    client_case: ClientCase,
    crl_case: CrlCase,
    root_list: Option<CrlCase>,
) -> Fixture {
    let mut ca = CertificateParams::new(Vec::new()).expect("CA params");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "local test CA");
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().expect("CA key");
    let mut roots = RootCertStore::empty();
    let (issuer, intermediate, root_crl) = if let Some(list) = root_list {
        let root_cert = ca.self_signed(&ca_key).unwrap();
        roots.add(root_cert.der().clone()).unwrap();
        let mut sub = ca.clone();
        sub.distinguished_name
            .push(DnType::CommonName, "intermediate");
        sub.serial_number = Some(30u64.into());
        let root = Issuer::new(ca, ca_key);
        let sub_key = KeyPair::generate().unwrap();
        let sub_cert = sub.signed_by(&sub_key, &root).unwrap();
        (
            Issuer::new(sub, sub_key),
            Some(sub_cert.der().clone()),
            Some(make_crl(&root, list, 1)),
        )
    } else {
        roots
            .add(ca.self_signed(&ca_key).unwrap().der().clone())
            .unwrap();
        (Issuer::new(ca, ca_key), None, None)
    };

    let mut client_params = leaf_params(10, ExtendedKeyUsagePurpose::ClientAuth);
    match client_case {
        ClientCase::Expired => client_params.not_after = date_time_ymd(2025, 1, 1),
        ClientCase::Future => client_params.not_before = date_time_ymd(2030, 1, 1),
        ClientCase::WrongPurpose => {
            client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        }
        _ => {}
    }
    let client_key = KeyPair::generate().expect("client key");
    let client = if matches!(client_case, ClientCase::Untrusted) {
        client_params
            .distinguished_name
            .push(DnType::CommonName, "foreign issuer");
        client_params
            .self_signed(&client_key)
            .expect("foreign client")
    } else {
        client_params
            .signed_by(&client_key, &issuer)
            .expect("client")
    };
    let mut client_der = client.der().as_ref().to_vec();
    if matches!(client_case, ClientCase::BadSignature) {
        *client_der.last_mut().expect("signature") ^= 1;
    }
    let server_key = KeyPair::generate().expect("server key");
    let server = leaf_params(20, ExtendedKeyUsagePurpose::ServerAuth)
        .signed_by(&server_key, &issuer)
        .expect("server");

    let crl = make_crl(&issuer, crl_case, 1);
    Fixture {
        roots,
        client: client_der.into(),
        client_key: key(&client_key),
        server: server.der().clone(),
        server_key: key(&server_key),
        crl,
        intermediate,
        root_crl,
        issuer,
    }
}

fn make_crl(
    issuer: &Issuer<'_, KeyPair>,
    crl_case: CrlCase,
    number: u64,
) -> CertificateRevocationListDer<'static> {
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2024, 1, 1),
        next_update: date_time_ymd(
            if matches!(crl_case, CrlCase::Expired) {
                2025
            } else {
                2027
            },
            1,
            1,
        ),
        crl_number: SerialNumber::from(number),
        issuing_distribution_point: None,
        revoked_certs: if let CrlCase::Revoked(serial) = crl_case {
            vec![RevokedCertParams {
                serial_number: SerialNumber::from(serial),
                revocation_time: date_time_ymd(2025, 1, 1),
                reason_code: None,
                invalidity_date: None,
            }]
        } else {
            Vec::new()
        },
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .expect("CRL");
    let mut crl_der = crl.der().as_ref().to_vec();
    if matches!(crl_case, CrlCase::BadSignature) {
        *crl_der.last_mut().expect("CRL signature") ^= 1;
    }
    crl_der.into()
}

fn pki_provider(
    version: &'static ::rustls::SupportedProtocolVersion,
    fixture: &Fixture,
    checking_role: TlsRole,
) -> RustlsProvider {
    let crypto = Arc::new(::rustls::crypto::ring::default_provider());
    let roots = Arc::new(fixture.roots.clone());
    let crls = || std::iter::once(fixture.crl.clone()).chain(fixture.root_crl.iter().cloned());
    let chain = |leaf: &CertificateDer<'static>| {
        std::iter::once(leaf.clone())
            .chain(fixture.intermediate.iter().cloned())
            .collect()
    };
    let mut server_verifier =
        WebPkiServerVerifier::builder_with_provider(roots.clone(), crypto.clone());
    if checking_role == TlsRole::Client {
        server_verifier = server_verifier
            .with_crls(crls())
            .enforce_revocation_expiration();
    }
    let mut client_verifier = WebPkiClientVerifier::builder_with_provider(roots, crypto.clone());
    if checking_role == TlsRole::Server {
        client_verifier = client_verifier
            .with_crls(crls())
            .enforce_revocation_expiration();
    }
    let mut client = ClientConfig::builder_with_details(crypto.clone(), Arc::new(CertificateClock))
        .with_protocol_versions(&[version])
        .expect("versions")
        .with_webpki_verifier(server_verifier.build().expect("server verifier"))
        .with_client_auth_cert(chain(&fixture.client), fixture.client_key.clone_key())
        .expect("client config");
    client.resumption = ::rustls::client::Resumption::disabled();
    let mut server = ServerConfig::builder_with_details(crypto, Arc::new(CertificateClock))
        .with_protocol_versions(&[version])
        .expect("versions")
        .with_client_cert_verifier(client_verifier.build().expect("client verifier"))
        .with_single_cert(chain(&fixture.server), fixture.server_key.clone_key())
        .expect("server config");
    server.session_storage = Arc::new(::rustls::server::NoServerSessionStorage {});
    server.send_tls13_tickets = 0;
    let (credential, trust, generation) = handles();
    let properties = |role| RustlsProfile {
        generation,
        peer_authentication: PeerAuthentication::Required,
        revocation_checked: role == checking_role,
        resumption: SessionResumption::Disabled,
    };
    let mut provider = RustlsProvider::new();
    provider.register_client(
        credential,
        trust,
        Arc::new(client),
        properties(TlsRole::Client),
    );
    provider.register_server(
        credential,
        trust,
        Arc::new(server),
        properties(TlsRole::Server),
    );
    provider
}

fn sessions(
    provider: &mut RustlsProvider,
    checking_role: TlsRole,
) -> (RustlsSession, RustlsSession) {
    let request = |role| {
        let mut request = config(role);
        if role == checking_role {
            request.policy.revocation = RevocationPolicy::Required;
        }
        request
    };
    (
        provider.start(request(TlsRole::Client)).expect("client"),
        provider.start(request(TlsRole::Server)).expect("server"),
    )
}

#[test]
fn current_crl_accepts_valid_peers_and_records_checked_status() {
    for version in [&version::TLS12, &version::TLS13] {
        for checking_role in [TlsRole::Client, TlsRole::Server] {
            let mut provider = pki_provider(
                version,
                &fixture(ClientCase::Valid, CrlCase::Current),
                checking_role,
            );
            let (mut client, mut server) = sessions(&mut provider, checking_role);
            handshake(&mut client, &mut server).expect("valid PKI");
            assert_eq!(
                client
                    .channel_info()
                    .expect("client metadata")
                    .revocation_checked,
                checking_role == TlsRole::Client
            );
            assert_eq!(
                server
                    .channel_info()
                    .expect("server metadata")
                    .revocation_checked,
                checking_role == TlsRole::Server
            );
        }
    }
}

#[test]
fn rejects_invalid_client_certificate_chains() {
    for version in [&version::TLS12, &version::TLS13] {
        for case in [
            ClientCase::Untrusted,
            ClientCase::Expired,
            ClientCase::Future,
            ClientCase::WrongPurpose,
            ClientCase::BadSignature,
        ] {
            let mut provider =
                pki_provider(version, &fixture(case, CrlCase::Current), TlsRole::Server);
            let (mut client, mut server) = sessions(&mut provider, TlsRole::Server);
            let (role, error) = handshake(&mut client, &mut server).expect_err("invalid client");
            assert_eq!(role, TlsRole::Server);
            let RustlsError::Tls(::rustls::Error::InvalidCertificate(error)) = error else {
                panic!("expected certificate error, got {error:?}");
            };
            let expected = match case {
                ClientCase::Untrusted => matches!(error, CertificateError::UnknownIssuer),
                ClientCase::Expired => matches!(
                    error,
                    CertificateError::Expired | CertificateError::ExpiredContext { .. }
                ),
                ClientCase::Future => matches!(
                    error,
                    CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. }
                ),
                ClientCase::WrongPurpose => matches!(
                    error,
                    CertificateError::InvalidPurpose
                        | CertificateError::InvalidPurposeContext { .. }
                ),
                ClientCase::BadSignature => matches!(error, CertificateError::BadSignature),
                ClientCase::Valid => false,
            };
            assert!(expected, "unexpected certificate error: {error:?}");
            assert!(server.channel_info().is_none());
            assert_terminal(&mut server);
        }
    }
}

#[test]
fn revoked_peers_and_expired_or_badly_signed_crls_fail_closed() {
    for version in [&version::TLS12, &version::TLS13] {
        for checking_role in [TlsRole::Client, TlsRole::Server] {
            let serial = if checking_role == TlsRole::Client {
                20
            } else {
                10
            };
            for case in [
                CrlCase::Revoked(serial),
                CrlCase::Expired,
                CrlCase::BadSignature,
            ] {
                let mut provider =
                    pki_provider(version, &fixture(ClientCase::Valid, case), checking_role);
                let (mut client, mut server) = sessions(&mut provider, checking_role);
                let (role, error) =
                    handshake(&mut client, &mut server).expect_err("invalid CRL or revoked peer");
                assert_eq!(role, checking_role);
                let RustlsError::Tls(error) = error else {
                    panic!("expected TLS verification error, got {error:?}");
                };
                assert!(
                    match case {
                        CrlCase::Revoked(_) => matches!(
                            error,
                            ::rustls::Error::InvalidCertificate(CertificateError::Revoked)
                        ),
                        CrlCase::Expired => matches!(
                            error,
                            ::rustls::Error::InvalidCertificate(
                                CertificateError::ExpiredRevocationList
                                    | CertificateError::ExpiredRevocationListContext { .. }
                            )
                        ),
                        CrlCase::BadSignature => matches!(
                            error,
                            ::rustls::Error::InvalidCertRevocationList(
                                ::rustls::CertRevocationListError::BadSignature
                            )
                        ),
                        CrlCase::Current => false,
                    },
                    "unexpected CRL error: {error:?}"
                );
                let rejected = if role == TlsRole::Client {
                    &mut client
                } else {
                    &mut server
                };
                assert!(rejected.channel_info().is_none());
                assert_terminal(rejected);
            }
        }
    }
}

#[test]
fn replacing_crl_rechecks_previously_resumable_peer() {
    use super::negative::{enable_resumption, resumable_pair};
    for version in [&version::TLS12, &version::TLS13] {
        for checking in [TlsRole::Client, TlsRole::Server] {
            for stateless in [false, true] {
                let mut certificates = fixture(ClientCase::Valid, CrlCase::Current);
                let mut provider = pki_provider(version, &certificates, checking);
                enable_resumption(&mut provider, SessionResumption::Enabled);
                let (credential, trust, _) = handles();
                let key = (credential, trust);
                if stateless {
                    let server = Arc::make_mut(&mut provider.servers.get_mut(&key).unwrap().config);
                    server.ticketer = ::rustls::crypto::ring::Ticketer::new().unwrap();
                    server.session_storage = Arc::new(::rustls::server::NoServerSessionStorage {});
                }
                for expected in [false, true] {
                    let (mut client, mut server) = resumable_pair(&mut provider);
                    handshake(&mut client, &mut server).unwrap();
                    assert_eq!(client.channel_info().unwrap().resumed, expected);
                    assert_eq!(server.channel_info().unwrap().resumed, expected);
                }

                let serial = if checking == TlsRole::Client { 20 } else { 10 };
                certificates.crl = make_crl(&certificates.issuer, CrlCase::Revoked(serial), 2);
                let mut updated = pki_provider(version, &certificates, checking);
                match checking {
                    TlsRole::Server => {
                        let previous = &provider.servers[&key];
                        let mut next = updated.servers.remove(&key).unwrap().config;
                        let config = Arc::make_mut(&mut next);
                        config.session_storage = previous.config.session_storage.clone();
                        config.ticketer = previous.config.ticketer.clone();
                        config.send_tls13_tickets = previous.config.send_tls13_tickets;
                        provider.register_server(credential, trust, next, previous.properties);
                    }
                    TlsRole::Client => {
                        let previous = &provider.clients[&key];
                        let mut next = updated.clients.remove(&key).unwrap().config;
                        Arc::make_mut(&mut next).resumption = previous.config.resumption.clone();
                        provider.register_client(credential, trust, next, previous.properties);
                    }
                }
                let (mut client, mut server) = resumable_pair(&mut provider);
                let (role, error) = handshake(&mut client, &mut server).unwrap_err();
                assert_eq!(role, checking);
                assert!(matches!(
                    error,
                    RustlsError::Tls(::rustls::Error::InvalidCertificate(
                        CertificateError::Revoked
                    ))
                ));
                let verifier = if role == TlsRole::Server {
                    &mut server
                } else {
                    &mut client
                };
                assert!(verifier.channel_info().is_none());
                assert_terminal(verifier);
            }
        }
    }
}

#[test]
fn both_roles_verify_intermediate_ca_and_require_its_revocation_status() {
    for version in [&version::TLS12, &version::TLS13] {
        for role in [TlsRole::Client, TlsRole::Server] {
            for (list, missing, expected) in [
                (CrlCase::Current, false, None),
                (
                    CrlCase::Current,
                    true,
                    Some(CertificateError::UnknownRevocationStatus),
                ),
                (CrlCase::Revoked(30), false, Some(CertificateError::Revoked)),
            ] {
                let mut fixture = chain_fixture(ClientCase::Valid, CrlCase::Current, Some(list));
                if missing {
                    fixture.root_crl = None;
                }
                let mut provider = pki_provider(version, &fixture, role);
                let (mut client, mut server) = sessions(&mut provider, role);
                let result = handshake(&mut client, &mut server);
                if let Some(expected) = expected {
                    let (failed, error) = result.unwrap_err();
                    assert_eq!(failed, role);
                    assert!(
                        matches!(error, RustlsError::Tls(::rustls::Error::InvalidCertificate(actual)) if actual == expected)
                    );
                    assert_terminal(if role == TlsRole::Client {
                        &mut client
                    } else {
                        &mut server
                    });
                } else {
                    result.unwrap();
                }
            }
        }
    }
}
