use super::board;
use openiec61850_r_session::{
    HmacSha256Key, Protection, Signature,
    enrollment::{self, Attempt, Credentials, Offer, Request},
    grant_channel::{Authority, Packet},
    sqlite_epochs::group_keys::GroupKeyStore,
};
use std::{
    fs,
    net::UdpSocket,
    path::PathBuf,
    time::{Duration, Instant},
};
fn random<const N: usize>() -> [u8; N] {
    let mut x = [0; N];
    getrandom::getrandom(&mut x).unwrap();
    x
}
fn work() -> PathBuf {
    std::env::var_os("OPENIEC_COLD_WORK")
        .expect("isolated test directory")
        .into()
}
fn key(path: &str) -> [u8; 32] {
    fs::read(work().join(path)).unwrap().try_into().unwrap()
}

#[test]
fn enrollment_binds_each_boot_attempt_and_rejects_corruption() {
    let root = random();
    let salt = random();
    let boot = random();
    let attempt = Attempt::new(&root, boot, 1);
    let creds = Credentials {
        group: [1; 16],
        generation: 3,
        floor: 47,
        session: random(),
        traffic: random(),
    };
    let wire = enrollment::offer(&root, attempt.request(), salt, &creds).unwrap();
    for foreign in [
        Attempt::new(&root, boot, 2),
        Attempt::new(&root, random(), 1),
    ] {
        assert!(foreign.finish(&root, &wire).is_err());
    }
    let mut invalid = wire;
    invalid[20] ^= 1;
    assert!(
        Attempt::new(&root, boot, 1)
            .finish(&root, &invalid)
            .is_err()
    );
    assert!(enrollment::authenticate(&random(), attempt.request()).is_err());
    let got = attempt.finish(&root, &wire).unwrap();
    assert_eq!((got.group, got.generation, got.floor), (creds.group, 3, 47));
    assert!(got.traffic == creds.traffic && got.session == creds.session);
}

struct Slot {
    request: Request,
    response: Offer,
    authority: Authority,
    telemetry: [u8; 32],
}
#[test]
#[ignore = "Hardware soak subprocess; started by cold-grant-soak.py"]
#[allow(
    clippy::chunks_exact_to_as_chunks,
    clippy::format_collect,
    clippy::too_many_lines,
    reason = "Collect formatted text fragments. Keep slice iteration. Keep the ordered steps together"
)]
fn cold_center() {
    let dir = work();
    let root = key("root");
    let main = dir.join("ledger");
    let witness = dir.join("witness");
    let store = if main.exists() {
        GroupKeyStore::open_guarded(&main, &witness, 1).unwrap()
    } else {
        let mut s = GroupKeyStore::provision_guarded(&main, &witness).unwrap();
        s.issue(0, 1_000_000, |_, k| {
            fs::write(dir.join("traffic"), k).unwrap();
            Ok(())
        })
        .unwrap();
        s
    };
    let traffic = key("traffic");
    let group = store.group_id().unwrap();
    let (id, active) = store.current().unwrap();
    assert!(active);
    let checkpoint = rusqlite::Connection::open(dir.join("publisher")).unwrap();
    checkpoint.execute_batch("CREATE TABLE IF NOT EXISTS checkpoint(id INTEGER PRIMARY KEY CHECK(id=1),frontier INTEGER NOT NULL); INSERT OR IGNORE INTO checkpoint VALUES(1,0)").unwrap();
    let socket = UdpSocket::bind(("192.168.77.1", 12012)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let (mut live, mut pending): (Option<Slot>, Option<Slot>) = (None, None);
    println!("CENTER READY pid={}", std::process::id());
    while !dir.join("stop").exists() {
        let mut buffer = [0; 256];
        let Ok((n, addr)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        if addr.to_string() != "192.168.77.2:12011" {
            continue;
        }
        let bytes = &buffer[..n];
        if let Ok(req) = <&Request>::try_from(bytes) {
            if enrollment::authenticate(&root, req).is_err()
                || store.current().unwrap() != (id, true)
            {
                continue;
            }
            if pending.as_ref().is_none_or(|s| &s.request != req) {
                let (authority, session) = store.enroll_receiver_channel(id).unwrap();
                let floor: u32 = checkpoint
                    .query_row("SELECT frontier FROM checkpoint WHERE id=1", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                let mut telemetry = [0; 32];
                HmacSha256Key::new(1, Signature::HmacSha256_256, session.as_slice())
                    .unwrap()
                    .sign(b"RGT1 device telemetry", &mut telemetry)
                    .unwrap();
                let response = enrollment::offer(
                    &root,
                    req,
                    random(),
                    &Credentials {
                        group,
                        generation: id.generation,
                        floor,
                        session: *session,
                        traffic,
                    },
                )
                .unwrap();
                pending = Some(Slot {
                    request: *req,
                    response,
                    authority,
                    telemetry,
                });
            }
            socket
                .send_to(&pending.as_ref().unwrap().response, addr)
                .unwrap();
        } else if let Ok(packet) = <&Packet>::try_from(bytes) {
            let debit = || store.reserve_receiver_block(id).is_ok();
            let reply = live
                .as_mut()
                .and_then(|s| s.authority.respond(packet, debit).ok())
                .or_else(|| {
                    let reply = pending.as_mut()?.authority.respond(packet, debit).ok()?;
                    live = pending.take();
                    Some(reply)
                });
            if let Some(reply) = reply {
                socket.send_to(&reply, addr).unwrap();
            }
        } else if n == 76 && &bytes[..4] == b"RGT1" {
            let Some(s) = live.as_ref() else { continue };
            if bytes[4..20] != s.request[4..20]
                || HmacSha256Key::new(1, Signature::HmacSha256_256, &s.telemetry)
                    .unwrap()
                    .verify(&bytes[..44], &bytes[44..])
                    .is_err()
            {
                continue;
            }
            let counters: Vec<_> = bytes[20..44]
                .chunks_exact(4)
                .map(|x| u32::from_be_bytes(x.try_into().unwrap()))
                .collect();
            let boot = bytes[4..20]
                .iter()
                .map(|v| format!("{v:02x}"))
                .collect::<String>();
            println!(
                "STATUS boot={boot} seq={} accepted={} denied={} invalid={} cycles={} grants={}",
                counters[0], counters[1], counters[2], counters[3], counters[4], counters[5]
            );
        }
    }
}
#[test]
#[ignore = "Hardware soak subprocess; started by cold-grant-soak.py"]
fn cold_publisher() {
    let dir = work();
    let secret = key("traffic");
    let udp = UdpSocket::bind(("192.168.77.1", 12101)).unwrap();
    socket2::SockRef::from(&udp)
        .set_multicast_if_v4(&"192.168.77.1".parse().unwrap())
        .unwrap();
    udp.set_multicast_ttl_v4(1).unwrap();
    let db = rusqlite::Connection::open(dir.join("publisher")).unwrap();
    let key = openiec61850_r_session::gmac64::Gmac64Key::new(1, &secret, |_| Ok(())).unwrap();
    let first: u32 = db
        .query_row("SELECT frontier FROM checkpoint WHERE id=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let start = Instant::now();
    for index in 0..90_000u32 {
        let seq = first.checked_add(index).unwrap();
        if index % 25 == 0 {
            if dir.join("stop").exists() {
                return;
            }
            assert_eq!(
                db.execute(
                    "UPDATE checkpoint SET frontier=? WHERE frontier=?",
                    rusqlite::params![seq + 25, seq]
                )
                .unwrap(),
                1
            );
        }
        let packet = board::numbered_frame(seq, &key);
        let due = start + Duration::from_millis(u64::from(index) * 10);
        while Instant::now() < due {
            std::hint::spin_loop();
        }
        udp.send_to(&packet, ("239.192.77.2", 12001)).unwrap();
    }
    panic!("soak exceeded time limit");
}
