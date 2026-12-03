use super::board::Publisher;
use openiec61850_r_session::{
    Protection, SessionError,
    grant_channel::{Authority, Receiver},
    sqlite_epochs::group_keys::GroupKeyStore,
};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpStream, UdpSocket},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn fresh_enrollment_isolates_devices_and_atomically_charges_a_block() {
    let dir = std::env::temp_dir().join(format!("openiec-grant-enroll-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut store =
        GroupKeyStore::provision_guarded(&dir.join("main"), &dir.join("witness")).unwrap();
    let mut traffic = [0; 32];
    let id = store
        .issue(0, 128, |_, secret| {
            traffic.copy_from_slice(secret);
            Ok(())
        })
        .unwrap();
    let (mut authority, session) = store.enroll_receiver_channel(id).unwrap();
    let root = [0x4b; 32];
    let request = openiec61850_r_session::enrollment::Attempt::new(&root, [0x71; 16], 1);
    assert!(
        store
            .offer_enrollment(&[0; 32], request.request(), 41, |_| panic!(
                "invalid request reached vault"
            ))
            .is_err()
    );
    assert!(
        store
            .offer_enrollment(&root, request.request(), 41, |_| Ok(
                zeroize::Zeroizing::new([0; 32])
            ))
            .is_err()
    );
    let (offer, _channel) = store
        .offer_enrollment(&root, request.request(), 41, |selected| {
            assert_eq!(selected, id);
            Ok(zeroize::Zeroizing::new(traffic))
        })
        .unwrap();
    let credentials = request.finish(&root, &offer).unwrap();
    assert_eq!(credentials.floor, 41);
    assert_eq!(credentials.traffic, traffic);
    let (mut foreign, _) = store.enroll_receiver_channel(id).unwrap();
    let mut device = Receiver::new(&session, store.group_id().unwrap(), id.generation, traffic);
    let request = device.poll(0).unwrap().unwrap();
    assert!(
        foreign
            .respond(&request, || panic!("foreign device reached the ledger"))
            .is_err()
    );
    let reply = authority
        .respond(&request, || store.reserve_receiver_block(id).is_ok())
        .unwrap();
    assert!(store.reserve_receiver_block(id).is_err());
    assert_eq!(
        authority
            .respond(&request, || panic!("duplicate charge"))
            .unwrap(),
        reply
    );
    device.receive(1, &reply).unwrap();
    store.revoke(id).unwrap();
    assert!(store.enroll_receiver_channel(id).is_err());
    drop(store);
    for name in ["main", "witness"] {
        std::fs::remove_file(dir.join(name)).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn retransmission_is_idempotent_and_stale_grants_do_not_reopen_admission() {
    let secret = [7; 32];
    let mut device = Receiver::new(&[9; 32], [4; 16], 3, secret);
    let mut center = Authority::new(&[9; 32], [4; 16], 3, Sha256::digest(secret).into());
    let p = device.poll(0).unwrap().unwrap();
    let reply = center.respond(&p, || true).unwrap();
    assert_eq!(p, device.poll(101).unwrap().unwrap());
    assert_eq!(
        reply,
        center.respond(&p, || panic!("duplicate charge")).unwrap()
    );
    let mut damaged = reply;
    damaged[12] ^= 1;
    assert!(device.receive(102, &damaged).is_err());
    device.receive(103, &reply).unwrap();
    assert!(device.receive(104, &reply).is_err());
    assert!(device.poll(200).unwrap().is_none());
    let renewed = device.poll(1500).unwrap().unwrap();
    let denied = center.respond(&renewed, || false).unwrap();
    assert!(center.respond(&p, || true).is_err());
    assert!(device.receive(1501, &reply).is_err());
    assert!(device.receive(1502, &denied).is_err());
    assert_eq!(
        device
            .verifier(|| 1503)
            .unwrap()
            .verify_gmac64(&[0; 12], b"x", &[0; 8]),
        Err(SessionError::Key)
    );
    let after = device.poll(1700).unwrap().unwrap();
    let late = center.respond(&after, || true).unwrap();
    assert!(device.receive(3700, &late).is_err());
    assert!(device.poll(3699).is_err());
    assert!(device.poll(4000).is_err());
}

#[test]
#[ignore = "Requires grant-lab SRAM image, isolated Ethernet, RTT, and the pinned MMS client"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn stm32_grant_network_mms_sv() {
    let dir = std::env::temp_dir().join(format!("openiec-grant-net-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut store =
        GroupKeyStore::provision_guarded(&dir.join("main"), &dir.join("witness")).unwrap();
    let group = store.group_id().unwrap();
    let mut secret = [0; 32];
    let id = store
        .issue(0, 8192, |_, key| {
            secret.copy_from_slice(key);
            Ok(())
        })
        .unwrap();
    let (mut center, session) = store.enroll_receiver_channel(id).unwrap();
    let udp = UdpSocket::bind(("192.168.77.1", 12012)).unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let publisher = Publisher::series(id.generation, &secret, 800);
    let mut bridge = TcpStream::connect("127.0.0.1:9090").unwrap();
    bridge
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    for bytes in [
        &group[..],
        &id.generation.to_be_bytes(),
        &secret,
        session.as_slice(),
    ] {
        bridge.write_all(bytes).unwrap();
    }
    let mut reader = BufReader::new(bridge);
    let (start_tx, start_rx) = std::sync::mpsc::channel();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = stop.clone();
    let worker = std::thread::spawn(move || {
        let mut start = None;
        let mut dropped = 0;
        let timeout = Instant::now() + Duration::from_secs(35);
        while !done.load(std::sync::atomic::Ordering::Acquire) && Instant::now() < timeout {
            if let Ok(t) = start_rx.try_recv() {
                start = Some(t);
            }
            let mut bytes = [0; 30];
            if let Ok((29, addr)) = udp.recv_from(&mut bytes) {
                if addr.to_string() != "192.168.77.2:12011" {
                    continue;
                }
                if start.is_some_and(|t: Instant| (2000..5000).contains(&t.elapsed().as_millis())) {
                    dropped += 1;
                    continue;
                }
                if let Ok(reply) = center.respond(bytes[..29].try_into().unwrap(), || {
                    store.reserve_receiver_block(id).is_ok()
                }) {
                    udp.send_to(&reply, addr).unwrap();
                }
            }
        }
        dropped
    });
    let wait = |reader: &mut BufReader<TcpStream>, marker: &str| {
        let end = Instant::now() + Duration::from_secs(15);
        loop {
            assert!(Instant::now() < end, "missing {marker}");
            let mut line = String::new();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line.contains("GRANT") || line.contains("panicked") {
                println!("{}", line.trim());
            }
            if line.contains(marker) {
                return line;
            }
        }
    };
    wait(&mut reader, "GRANT NETWORK READY");
    let mut peer =
        Command::new(std::env::var_os("OPENIEC61850_BOARD_MMS_PEER").expect("MMS peer path"))
            .args(["192.168.77.2", "--read-load-seconds", "10"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
    let mut output = BufReader::new(peer.stdout.take().unwrap());
    wait_mms_start(&mut output);
    start_tx.send(Instant::now()).unwrap();
    publisher.send();
    let closed = wait(&mut reader, "GRANT CLOSED");
    let resumed = wait(&mut reader, "GRANT RESUMED");
    let result = wait(&mut reader, "GRANT DONE");
    let field = |s: &str, name: &str| -> u32 {
        s.split_whitespace()
            .find_map(|v| v.strip_prefix(name))
            .unwrap()
            .parse()
            .unwrap()
    };
    assert!((200..500).contains(&field(&closed, "accepted=")));
    assert!((495..550).contains(&field(&resumed, "seq=")));
    assert_eq!(field(&result, "accepted=") + field(&result, "denied="), 800);
    assert_eq!(field(&result, "invalid="), 0);
    assert!(field(&result, "grants=") >= 4 && field(&result, "max_cycles=") < 960_000);
    stop.store(true, std::sync::atomic::Ordering::Release);
    let dropped = worker.join().unwrap();
    assert!(dropped > 0);
    println!("GRANT outage_requests_dropped={dropped}");
    let rest = output
        .lines()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .join("\n");
    println!("{rest}");
    assert!(peer.wait().unwrap().success() && rest.contains("MMS-LOAD requests="));
    std::fs::remove_file(dir.join("main")).unwrap();
    std::fs::remove_file(dir.join("witness")).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
fn wait_mms_start(reader: &mut impl BufRead) {
    for line in reader.lines() {
        if line.unwrap().contains("MMS-LOAD START") {
            return;
        }
    }
    panic!("MMS load did not start");
}
