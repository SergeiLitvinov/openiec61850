//! Opt-in physical STM32 check. Keys enter the board only in authenticated Ethernet offers.
use super::*;
use openiec61850_r_session::enrollment::{self, Credentials};
use std::{
    net::{Ipv4Addr, TcpStream},
    time::{Duration, Instant},
};

struct Board {
    rtt: BufReader<TcpStream>,
    management: UdpSocket,
    data: UdpSocket,
    root: [u8; 32],
    boot: [u8; 16],
    expired: bool,
}
impl Board {
    fn connect() -> Self {
        let host = Ipv4Addr::new(192, 168, 77, 1);
        let management = UdpSocket::bind((host, 12012)).unwrap();
        management
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
        management.connect("192.168.77.2:12011").unwrap();
        // Establish the return flow on hosts filtering unsolicited inbound UDP.
        management.send(&[]).unwrap();
        let data = UdpSocket::bind((host, 12101)).unwrap();
        socket2::SockRef::from(&data)
            .set_multicast_if_v4(&host)
            .unwrap();
        data.set_multicast_ttl_v4(1).unwrap();
        let mut rtt = TcpStream::connect("127.0.0.1:9090").unwrap();
        rtt.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let mut root = [0; 32];
        let mut boot = [0; 16];
        getrandom::getrandom(&mut root).unwrap();
        getrandom::getrandom(&mut boot).unwrap();
        rtt.write_all(&root).unwrap();
        rtt.write_all(&boot).unwrap();
        Self {
            rtt: BufReader::new(rtt),
            management,
            data,
            root,
            boot,
            expired: false,
        }
    }
    fn expect(&mut self, expected: &str) {
        if expected == "BOARD LEASE EXPIRED" && std::mem::take(&mut self.expired) {
            return;
        }
        let start = Instant::now();
        let mut line = String::new();
        while start.elapsed() < Duration::from_secs(8) {
            line.clear();
            assert!(
                self.rtt.read_line(&mut line).unwrap() > 0,
                "RTT closed awaiting {expected}"
            );
            if line.starts_with("OLD LEASE REMAINING ") {
                print!("{line}");
            }
            if line.trim() == expected {
                println!("{}", line.trim());
                return;
            }
            if line.trim() == "BOARD LEASE EXPIRED" && expected.starts_with("BOARD PHY") {
                println!("{}", line.trim());
                self.expired = true;
                continue;
            }
            assert!(
                !line.starts_with("BOARD ") && !line.contains("panicked"),
                "expected {expected}, observed {}",
                line.trim()
            );
        }
        panic!("board deadline awaiting {expected}")
    }
    fn phy(&mut self, command: u8, expected: &str) {
        self.rtt.get_mut().write_all(&[command]).unwrap();
        self.expect(expected);
    }
    fn await_network(&self) {
        let deadline = Instant::now() + Duration::from_secs(18);
        self.management
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        loop {
            assert!(
                Instant::now() < deadline,
                "no authenticated Ethernet request after link recovery"
            );
            let _ = self.management.send(&[]);
            let mut data = [0; 256];
            if let Ok(n) = self.management.recv(&mut data)
                && let Ok(req) = (&data[..n]).try_into()
                && enrollment::authenticate(&self.root, req).is_ok()
                && req[4..20] == self.boot
            {
                break;
            }
        }
        self.management
            .set_read_timeout(Some(Duration::from_secs(4)))
            .unwrap();
    }
    fn offer(&mut self, key: &Delivered, kind: SessionKind) -> enrollment::Offer {
        // Drain stale request retries before answering a fresh board request.
        self.management.set_nonblocking(true).unwrap();
        let mut buf = [0; 256];
        while self.management.recv_from(&mut buf).is_ok() {}
        self.management.set_nonblocking(false).unwrap();
        let (n, from) = self.management.recv_from(&mut buf).unwrap();
        assert_eq!(from, "192.168.77.2:12011".parse().unwrap());
        let req = buf[..n].try_into().unwrap();
        enrollment::authenticate(&self.root, req).unwrap();
        assert_eq!(req[4..20], self.boot);
        let offer = make_offer(&self.root, req, key, kind);
        self.management.send_to(&offer, from).unwrap();
        self.expect(&format!("BOARD INSTALLED {}", key.spi));
        offer
    }
    fn send(&self, key: &Delivered, kind: SessionKind, seq: u32) {
        send_application(&self.data, key, kind, seq);
    }
}
fn make_offer(
    root: &[u8; 32],
    req: &enrollment::Request,
    key: &Delivered,
    kind: SessionKind,
) -> enrollment::Offer {
    let mut salt = [0; 16];
    let mut session = [0; 32];
    getrandom::getrandom(&mut salt).unwrap();
    getrandom::getrandom(&mut session).unwrap();
    enrollment::offer(
        root,
        req,
        salt,
        &Credentials {
            group: [if kind == SessionKind::Goose { 1 } else { 2 }; 16],
            generation: key.spi,
            floor: 0,
            traffic: key.secret,
            session,
        },
    )
    .unwrap()
}
fn send_application(data: &UdpSocket, key: &Delivered, kind: SessionKind, seq: u32) {
    let mut frame = [0; 256];
    let p = application_frame(kind, 1, &mut frame);
    let mut packet = [0; 512];
    let n = encode_into_with_profile(
        SessionMessage {
            header: SessionHeader {
                kind,
                key_id: key.spi,
                sequence: seq,
                time_of_next_key: 0,
                time_to_next_key: 0,
            },
            payloads: &[p],
            nonce: None,
        },
        &key.key(),
        SessionWireProfile::PINNED_RECEIVER,
        SessionLimits::default(),
        &mut [0; 512],
        &mut packet,
    )
    .unwrap();
    data.send_to(&packet[..n], ("239.192.77.2", 12001)).unwrap();
}

#[derive(Clone, Copy, PartialEq)]
enum Outage {
    Management,
    Long,
    Short,
}

fn scenario(board: &mut Board, kind: SessionKind, stream: &str, outage: Outage) {
    let mut peer = Command::new(std::env::var_os("OPENIEC_SIGMA_PUSH_PEER").unwrap())
        .args([stream, "missed"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = peer.stdout.take().unwrap();
    let mut cmd = peer.stdin.take().unwrap();
    let publisher = push::delivered(&mut input, 0);
    let _ = push::delivered(&mut input, 0);
    let subscriber = push::delivered(&mut input, 0);
    let _ = push::delivered(&mut input, 0);
    let old = publisher.key_at(0).unwrap();
    let old_offer = board.offer(subscriber.key_at(0).unwrap(), kind);
    board.send(old, kind, 1);
    board.expect(&format!("BOARD ACCEPT {} 1", old.spi));
    if outage != Outage::Management {
        board.phy(b'D', "BOARD PHY DOWN");
    }
    cmd.write_all(b"revoke\n").unwrap();
    let next = push::delivered(&mut input, 0);
    let next = next.key_at(0).unwrap();
    assert_ne!(next.spi, old.spi);
    if outage != Outage::Management {
        board.phy(b'Q', "BOARD PHY STILL DOWN");
    }
    if outage != Outage::Short {
        board.expect("BOARD LEASE EXPIRED");
    }
    if outage != Outage::Management {
        board.phy(b'U', "BOARD PHY UP");
        board.await_network();
    }
    board.send(old, kind, 2);
    board.expect(if outage == Outage::Short {
        "BOARD EARLY CLOSED"
    } else {
        "BOARD CLOSED"
    });
    // The device has begun a new attempt. Its old encrypted offer cannot reopen it.
    let mut discard = [0; 256];
    board.management.recv_from(&mut discard).unwrap();
    board
        .management
        .send_to(&old_offer, "192.168.77.2:12011")
        .unwrap();
    board.expect("BOARD REFUSED OFFER");
    cmd.write_all(b"reconnect\n").unwrap();
    let received = push::delivered(&mut input, 0);
    assert!(peer.wait().unwrap().success());
    board.offer(received.key_at(0).unwrap(), kind);
    board.send(old, kind, 3);
    board.expect(&format!("BOARD STALE {}", next.spi));
    board.send(next, kind, 0);
    board.expect(&format!("BOARD ACCEPT {} 0", next.spi));
    let outage = if outage == Outage::Short {
        "short link loss"
    } else if outage != Outage::Management {
        "physical link loss"
    } else {
        "missed withdrawal"
    };
    println!("STM32 {stream} {outage} and authenticated recovery PASS");
}
#[test]
#[ignore = "requires SRAM missed-revoke firmware, Ethernet, RTT and pinned Sigma GDOI"]
fn disconnected_subscriber() {
    let mut board = Board::connect();
    scenario(&mut board, SessionKind::Goose, "goose", Outage::Management);
    board.expect("BOARD LEASE EXPIRED");
    scenario(
        &mut board,
        SessionKind::SampledValues,
        "sv",
        Outage::Management,
    );
}

#[test]
#[ignore = "powers down the STM32 Ethernet PHY via RTT during GDOI revocation"]
fn physical_link_recovery() {
    let mut board = Board::connect();
    scenario(&mut board, SessionKind::Goose, "goose", Outage::Long);
    board.expect("BOARD LEASE EXPIRED");
    scenario(&mut board, SessionKind::SampledValues, "sv", Outage::Long);
}

#[test]
#[ignore = "requires STM32 PHY and independent GDOI authority"]
fn short_link_recovery() {
    let mut board = Board::connect();
    scenario(&mut board, SessionKind::Goose, "goose", Outage::Short);
    board.expect("BOARD LEASE EXPIRED");
    scenario(&mut board, SessionKind::SampledValues, "sv", Outage::Short);
}
#[test]
#[ignore = "requires the signed-push SRAM image, RTT, Ethernet and independent center"]
fn signed_push_on_device() {
    use std::io::Read;
    let mut groups = Vec::new();
    for (kind, stream) in [
        (SessionKind::Goose, "goose"),
        (SessionKind::SampledValues, "sv"),
    ] {
        let mut peer = Command::new(std::env::var_os("OPENIEC_SIGMA_PUSH_PEER").unwrap())
            .arg(stream)
            .env("OPENIEC_BOARD_SIGNED_PUSH", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = peer.stdout.take().unwrap();
        let old = push::delivered(&mut input, 0);
        let new = push::delivered(&mut input, 0);
        let _ = push::delivered(&mut input, 0);
        let _ = push::delivered(&mut input, 0);
        let mut context = [0; 202];
        input.read_exact(&mut context).unwrap();
        peer.stdin.take().unwrap().write_all(b"activate\n").unwrap();
        let packet = push::read_push(&mut input);
        assert!(peer.wait().unwrap().success());
        groups.push((kind, stream, old, new, context, packet));
    }
    let mut board = Board::connect();
    for (_, _, _, _, context, _) in &groups {
        board.rtt.get_mut().write_all(context).unwrap();
    }
    for (kind, stream, old, new, _, packet) in groups {
        let old = old.key_at(0).unwrap();
        let new = new.key_at(50_000).unwrap();
        board.offer(old, kind);
        board.send(old, kind, 1);
        board.expect(&format!("BOARD ACCEPT {} 1", old.spi));
        // Flip a CBC ciphertext bit affecting only raw signature bytes in the
        // last two signature blocks. Padding and all signed payloads stay intact.
        let mut bad = packet.clone();
        let index = bad.len() - 48;
        bad[index] ^= 1;
        board.management.send(&bad).unwrap();
        board.expect("BOARD PUSH REFUSED");
        board.send(old, kind, 2);
        board.expect(&format!("BOARD ACCEPT {} 2", old.spi));
        board.send(new, kind, 0);
        board.expect(&format!("BOARD STALE {}", old.spi));
        board.management.send(&packet).unwrap();
        board.expect(&format!("BOARD PUSH INSTALLED {}", new.spi));
        board.send(old, kind, 3);
        board.expect(&format!("BOARD STALE {}", new.spi));
        board.send(new, kind, 0);
        board.expect(&format!("BOARD ACCEPT {} 0", new.spi));
        board.management.send(&packet).unwrap();
        board.expect("BOARD PUSH REFUSED");
        board.send(new, kind, 1);
        board.expect(&format!("BOARD ACCEPT {} 1", new.spi));
        println!("STM32 {stream} signed push and authenticated recovery PASS");
        if kind == SessionKind::Goose {
            board.expect("BOARD LEASE EXPIRED");
        }
    }
}

#[test]
#[ignore = "physical native-pull SRAM fixture and independent Ethernet KDC"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn native_certificate_pull() {
    use std::io::Read;
    let exe = std::env::var_os("OPENIEC_SIGMA_PUSH_PEER").unwrap();
    let start = |mode: &str| {
        Command::new(&exe)
            .arg(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut child = start("native-center");
    let mut input = child.stdout.take().unwrap();
    let read_keys = |input: &mut std::process::ChildStdout| {
        core::array::from_fn::<_, 2, _>(|_| [push::delivered(input, 0), push::delivered(input, 0)])
    };
    let first = read_keys(&mut input);
    let mut blob = || {
        let mut n = [0; 2];
        input.read_exact(&mut n).unwrap();
        let mut b = vec![0; usize::from(u16::from_be_bytes(n))];
        input.read_exact(&mut b).unwrap();
        b
    };
    let mut initial = blob();
    let old_crl = blob();
    let crl = blob();
    let mut restart = blob();
    let mut successor = blob();
    let connect = || {
        let sock = TcpStream::connect("127.0.0.1:9090").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        BufReader::new(sock)
    };
    let mut rtt = connect();
    rtt.get_mut().write_all(&initial).unwrap();
    initial.fill(0);
    let data = UdpSocket::bind(("192.168.77.1", 12101)).unwrap();
    socket2::SockRef::from(&data)
        .set_multicast_if_v4(&Ipv4Addr::new(192, 168, 77, 1))
        .unwrap();
    let expect = |rtt: &mut BufReader<TcpStream>, mut events: Vec<String>| {
        let until = Instant::now() + Duration::from_secs(30);
        while !events.is_empty() {
            let mut line = String::new();
            assert!(Instant::now() < until && rtt.read_line(&mut line).unwrap() > 0);
            println!("{}", line.trim());
            assert!(!line.contains("panicked"));
            if line.starts_with("NATIVE ") {
                let i = events
                    .iter()
                    .position(|s| s == line.trim())
                    .expect("unexpected device response");
                events.swap_remove(i);
            }
        }
    };
    let kinds = [SessionKind::Goose, SessionKind::SampledValues];
    let check = |rtt: &mut BufReader<TcpStream>, event: &str, keys: [&Delivered; 2]| {
        expect(
            rtt,
            (0..2)
                .map(|i| format!("NATIVE {event} {i} {}", keys[i].spi))
                .collect(),
        );
        for (i, key) in keys.into_iter().enumerate() {
            send_application(&data, key, kinds[i], 0);
            expect(rtt, vec![format!("NATIVE DATA {i} {} 0", key.spi)]);
        }
    };
    let activate = |child: &mut std::process::Child| {
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"activate\n")
            .unwrap();
    };
    let finish = |mut child: std::process::Child| {
        child.stdin.take().unwrap().write_all(b"finish\n").unwrap();
        assert!(child.wait().unwrap().success());
    };
    check(
        &mut rtt,
        "PULL",
        first.each_ref().map(|k| k[0].key_at(0).unwrap()),
    );
    activate(&mut child);
    check(
        &mut rtt,
        "PUSH",
        first.each_ref().map(|k| k[1].key_at(50000).unwrap()),
    );
    let update = rtt.get_mut();
    update.write_all(b"U").unwrap();
    update
        .write_all(&u16::try_from(crl.len()).unwrap().to_be_bytes())
        .unwrap();
    update.write_all(&crl).unwrap();
    expect(&mut rtt, vec!["NATIVE TRUST UPDATED".to_string()]);
    expect(&mut rtt, vec!["NATIVE REGISTRATION REFUSED 3".to_string()]);
    rtt.get_mut().write_all(b"U").unwrap();
    rtt.get_mut()
        .write_all(&u16::try_from(old_crl.len()).unwrap().to_be_bytes())
        .unwrap();
    rtt.get_mut().write_all(&old_crl).unwrap();
    expect(&mut rtt, vec!["NATIVE CRL REFUSED".to_string()]);
    finish(child);
    let mut child = start("native-successor");
    let pipe = child.stdin.as_mut().unwrap();
    pipe.write_all(&u16::try_from(successor.len()).unwrap().to_be_bytes())
        .unwrap();
    pipe.write_all(&successor).unwrap();
    successor.fill(0);
    let mut input = child.stdout.take().unwrap();
    let replacement = read_keys(&mut input);
    check(
        &mut rtt,
        "PULL",
        replacement.each_ref().map(|k| k[0].key_at(0).unwrap()),
    );
    activate(&mut child);
    check(
        &mut rtt,
        "PUSH",
        replacement.each_ref().map(|k| k[1].key_at(50000).unwrap()),
    );
    drop(rtt);
    let loader = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/stm32f746-multicast/run-ram.ps1");
    assert!(
        Command::new("pwsh")
            .args(["-NoProfile", "-File"])
            .arg(loader)
            .args(["-Profile", "ied", "-Reload"])
            .status()
            .unwrap()
            .success()
    );
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"offline-rotation\n")
        .unwrap();
    let current = core::array::from_fn::<_, 2, _>(|_| push::delivered(&mut input, 0));
    let mut rtt = connect();
    restart[32..40].copy_from_slice(
        &std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_be_bytes(),
    );
    rtt.get_mut().write_all(&restart).unwrap();
    restart.fill(0);
    check(
        &mut rtt,
        "PULL",
        current.each_ref().map(|k| k.key_at(0).unwrap()),
    );
    finish(child);
    for s in ["goose", "sv"] {
        println!("STM32 {s} certificate pull and authenticated recovery PASS");
    }
}

#[test]
#[ignore = "requires missed-revoke SRAM firmware, isolated Ethernet and RTT"]
fn restored_center_requires_fresh_board_offer() {
    use openiec61850_r_session::sqlite_epochs::group_keys::GroupKeyStore;
    use std::fs;

    let mut board = Board::connect();
    for kind in [SessionKind::Goose, SessionKind::SampledValues] {
        let dir = std::env::temp_dir().join(format!(
            "openiec-restored-grant-{}-{kind:?}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let a = dir.join("authority");
        let w = dir.join("witness");
        let mut center = GroupKeyStore::provision_guarded(&a, &w).unwrap();
        let mut old = Delivered {
            spi: 1,
            secret: [0; 32],
        };
        let id = center
            .issue(0, 128, |_, s| {
                old.secret = *s;
                Ok(())
            })
            .unwrap();
        let old_offer = board.offer(&old, kind);
        board.send(&old, kind, 1);
        board.expect("BOARD ACCEPT 1 1");
        drop(center);
        fs::copy(&a, dir.join("backup-a")).unwrap();
        fs::copy(&w, dir.join("backup-w")).unwrap();
        board.phy(b'D', "BOARD PHY DOWN");
        let mut center = GroupKeyStore::open_guarded(&a, &w, 1).unwrap();
        center.revoke(id).unwrap();
        let mut new = Delivered {
            spi: 2,
            secret: [0; 32],
        };
        let next = center
            .issue(1, 128, |_, s| {
                new.secret = *s;
                Ok(())
            })
            .unwrap();
        let point = center.recovery_point().unwrap();

        let mut mac_key = [0; 32];
        getrandom::getrandom(&mut mac_key).unwrap();
        let tag = point.vault_tag(2, &mac_key);
        drop(center);
        fs::copy(dir.join("backup-a"), &a).unwrap();
        fs::copy(dir.join("backup-w"), &w).unwrap();
        let center = GroupKeyStore::recover_anchored(
            &a,
            &w,
            point.group,
            &mac_key,
            || Ok(2),
            || Ok((2, point, tag)),
        )
        .unwrap();
        assert!(center.bind(id, &old.secret).is_err());
        assert!(center.bind(next, &new.secret).is_ok());
        board.phy(b'U', "BOARD PHY UP");
        board.await_network();
        board.management.send(&old_offer).unwrap();
        board.expect("BOARD REFUSED OFFER");
        board.offer(&new, kind);
        board.send(&old, kind, 2);
        board.expect("BOARD STALE 2");
        board.send(&new, kind, 1);
        board.expect("BOARD ACCEPT 2 1");
        println!(
            "STM32 restored center {kind:?}: old offer refused, old packet refused, new packet accepted"
        );
        drop(center);
        fs::remove_dir_all(dir).unwrap();
        if kind == SessionKind::Goose {
            board.expect("BOARD LEASE EXPIRED");
        }
    }
}

#[path = "restarted_center.rs"]
mod restarted_center;
