//! Device and authority use distinct leaf credentials and real loopback TLS connections.
#![cfg(all(feature = "group-key-tls", any(windows, unix)))]
use openiec61850_r_session::{
    Protection, SessionError,
    sqlite_epochs::{
        EpochStoreError,
        group_keys::{
            GroupKeyStore,
            delivery::{DeviceKey, serve_with_policy},
        },
    },
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use zeroize::Zeroizing;
#[path = "group_key_delivery/board.rs"]
mod board;
#[path = "group_key_delivery/cold.rs"]
mod cold;
#[path = "group_key_delivery/renewal.rs"]
mod renewal;
#[test]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn remote_delivery_revoke_and_restored_database() {
    let dir = std::env::temp_dir().join(format!(
        "openiec-delivery-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&dir).unwrap();
    let main = dir.join("authority");
    let witness = dir.join("witness");
    let mut store = GroupKeyStore::provision_guarded(&main, &witness).unwrap();
    let group = store.group_id().unwrap();
    let mut secret = Zeroizing::new([0; 32]);
    let id = store
        .issue(0, 34 + 256, |_, k| {
            secret.copy_from_slice(k);
            Ok(())
        })
        .unwrap();
    drop(store);
    fs::copy(&main, dir.join("pre-use")).unwrap();

    let device = rcgen::generate_simple_self_signed(["device.test".to_string()]).unwrap();
    let server = rcgen::generate_simple_self_signed(["authority.test".to_string()]).unwrap();
    let device_pin: [u8; 32] = Sha256::digest(device.cert.der().as_ref()).into();
    let authority: [u8; 32] = Sha256::digest(server.cert.der().as_ref()).into();
    let mut devices = RootCertStore::empty();
    devices.add(device.cert.der().clone()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(server.cert.der().clone()).unwrap();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verify = WebPkiClientVerifier::builder_with_provider(Arc::new(devices), provider.clone())
        .build()
        .unwrap();
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verify)
            .with_single_cert(
                vec![server.cert.der().clone()],
                PrivatePkcs8KeyDer::from(server.signing_key.serialize_der()).into(),
            )
            .unwrap(),
    );
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![device.cert.der().clone()],
                PrivatePkcs8KeyDer::from(device.signing_key.serialize_der()).into(),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let allowed = AtomicBool::new(true);
    let disconnected = AtomicBool::new(false);
    let done = AtomicBool::new(false);
    let configure = |s: &TcpStream| {
        s.set_nonblocking(false).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    };
    std::thread::scope(|scope| {
        let thread = scope.spawn(|| {
            let service = GroupKeyStore::open_guarded(&main, &witness, 1).unwrap();
            let until = std::time::Instant::now() + Duration::from_secs(45);
            while !done.load(Ordering::Acquire) {
                assert!(std::time::Instant::now() < until);
                let socket = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                configure(&socket);
                if disconnected.load(Ordering::Acquire) {
                    drop(socket);
                    continue;
                }
                serve_with_policy(
                    StreamOwned::new(ServerConnection::new(server_cfg.clone()).unwrap(), socket),
                    &service,
                    |pin| pin == device_pin && allowed.load(Ordering::Acquire),
                    |requested| {
                        assert_eq!(requested, id);
                        Ok(secret.clone())
                    },
                    true,
                )
                .unwrap();
            }
        });
        let connect = || {
            let s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
                .map_err(|_| SessionError::Key)?;
            configure(&s);
            Ok(StreamOwned::new(
                ClientConnection::new(client_cfg.clone(), "authority.test".try_into().unwrap())
                    .unwrap(),
                s,
            ))
        };
        assert!(DeviceKey::fetch(connect().unwrap(), [0; 16], authority).is_err());
        let device = DeviceKey::fetch(connect().unwrap(), group, authority).unwrap();
        assert_eq!(device.id(), id);
        let bound = device.bind(connect).unwrap();
        let tag = bound.gmac(&[1; 12], b"payload").unwrap();
        bound
            .verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap())
            .unwrap();
        let clock = std::cell::Cell::new(0u64);
        let local = device.reserve_receiver(|| clock.get(), connect).unwrap();
        assert!(local.gmac(&[0; 12], b"forbidden").is_err());
        disconnected.store(true, Ordering::Release);
        for _ in 0..127 {
            local
                .verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap())
                .unwrap();
        }
        assert_eq!(
            local.verify_gmac64(&[1; 12], b"invalid", &[0; 8]),
            Err(SessionError::Authentication)
        );
        assert_eq!(
            local.verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap()),
            Err(SessionError::Key)
        );
        disconnected.store(false, Ordering::Release);
        if std::env::var_os("OPENIEC61850_STM32_GMAC_RTT").is_some() {
            use std::io::{BufRead, BufReader, Write};
            let publisher = board::Publisher::new(id.generation, &secret);
            let mut bridge = TcpStream::connect("127.0.0.1:9090").unwrap();
            bridge
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut reader = BufReader::new(bridge.try_clone().unwrap());
            bridge.write_all(&group).unwrap();
            bridge.write_all(&id.generation.to_be_bytes()).unwrap();
            bridge.write_all(secret.as_slice()).unwrap();
            let mut line = String::new();
            let expected = format!("GRANT {:02x?}", {
                let mut request = [0u8; 57];
                request[..4].copy_from_slice(b"RGK1");
                request[4..20].copy_from_slice(&group);
                request[20] = 4;
                request[21..25].copy_from_slice(&id.generation.to_be_bytes());
                request[25..].copy_from_slice(&id.fingerprint);
                request
            });
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.contains("GRANT ") {
                    assert_eq!(line.trim(), expected);
                    break;
                }
            }
            // Transfer this reservation only to the physically connected board.
            drop(device.reserve_receiver(|| clock.get(), connect).unwrap());
            bridge.write_all(&[0]).unwrap();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line.contains("GMAC READY") {
                    publisher.send();
                }
                if line.contains("GMAC DONE") {
                    println!("{}", line.trim());
                    assert!(line.contains("n=100 ") && line.contains("missed=0 "));
                    break;
                }
            }
        } else {
            let expiring = device.reserve_receiver(|| clock.get(), connect).unwrap();
            clock.set(2000);
            assert_eq!(
                expiring.verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap()),
                Err(SessionError::Key)
            );
            clock.set(0);
            assert_eq!(
                expiring.verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap()),
                Err(SessionError::Key)
            );
        }
        let mut sign_us = [0; 32];
        let mut verify_us = [0; 32];
        for (index, (sign, verify)) in sign_us.iter_mut().zip(&mut verify_us).enumerate() {
            let nonce = [u8::try_from(index + 10).unwrap(); 12];
            let start = std::time::Instant::now();
            let tag = bound.gmac(&nonce, b"payload").unwrap();
            *sign = start.elapsed().as_micros();
            let start = std::time::Instant::now();
            bound
                .verify_gmac64(&nonce, b"payload", (&tag[..8]).try_into().unwrap())
                .unwrap();
            *verify = start.elapsed().as_micros();
        }
        for (operation, mut samples) in [("sign", sign_us), ("verify", verify_us)] {
            samples.sort_unstable();
            println!(
                "loopback {operation} n=32 p50_us={} p95_us={} max_us={}",
                samples[15], samples[30], samples[31]
            );
        }
        disconnected.store(true, Ordering::Release);
        assert_eq!(bound.gmac(&[2; 12], b"offline"), Err(SessionError::Key));
        assert_eq!(
            bound.verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap()),
            Err(SessionError::Key)
        );
        disconnected.store(false, Ordering::Release);
        bound
            .verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap())
            .unwrap();
        allowed.store(false, Ordering::Release);
        assert!(bound.gmac(&[2; 12], b"payload").is_err());
        assert!(DeviceKey::fetch(connect().unwrap(), group, authority).is_err());
        allowed.store(true, Ordering::Release);
        let admin = GroupKeyStore::open_guarded(&main, &witness, 1).unwrap();
        admin.revoke(id).unwrap();
        assert!(
            bound
                .verify_gmac64(&[1; 12], b"payload", (&tag[..8]).try_into().unwrap())
                .is_err()
        );
        done.store(true, Ordering::Release);
        thread.join().unwrap();
        assert!(bound.gmac(&[3; 12], b"offline").is_err());
    });
    assert!(
        !GroupKeyStore::open_guarded(&main, &witness, 1)
            .unwrap()
            .current()
            .unwrap()
            .1
    );
    fs::copy(dir.join("pre-use"), &main).unwrap();
    assert!(matches!(
        GroupKeyStore::open_guarded(&main, &witness, 1),
        Err(EpochStoreError::RolledBack)
    ));
    assert!(GroupKeyStore::open(&main, 1).is_err());
    assert!(GroupKeyStore::recover_guarded(&main, &witness, [0; 16], 1).is_err());
    let mut recovered = GroupKeyStore::recover_guarded(&main, &witness, group, 1).unwrap();
    assert_eq!(recovered.current().unwrap(), (id, false));
    assert!(recovered.bind(id, &secret).is_err());
    let next = recovered
        .issue(1, 1, |_, key| {
            secret.copy_from_slice(key);
            Ok(())
        })
        .unwrap();
    drop(recovered);
    fs::copy(&main, dir.join("pre-use")).unwrap();
    let current = GroupKeyStore::open_guarded(&main, &witness, 2).unwrap();
    let active = current.bind(next, &secret).unwrap();
    let tag = active.gmac(&[4; 12], b"quota").unwrap();
    let short_tag = (&tag[..8]).try_into().unwrap();
    active.verify_gmac64(&[4; 12], b"quota", short_tag).unwrap();
    drop(active);
    drop(current);
    fs::copy(dir.join("pre-use"), &main).unwrap();
    assert!(matches!(
        GroupKeyStore::open_guarded(&main, &witness, 2),
        Err(EpochStoreError::RolledBack)
    ));
    let recovered = GroupKeyStore::recover_guarded(&main, &witness, group, 2).unwrap();
    assert_eq!(recovered.current().unwrap(), (next, true));
    assert_eq!(
        recovered
            .bind(next, &secret)
            .unwrap()
            .verify_gmac64(&[4; 12], b"quota", short_tag),
        Err(SessionError::Key)
    );
    drop(recovered);
    for path in [&main, &witness, &dir.join("pre-use")] {
        fs::remove_file(path).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}
