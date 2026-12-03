use super::*;
use openiec61850_r_session::sqlite_epochs::group_keys::{
    GroupKeyId, GroupKeyStore, GroupRecoveryPoint,
};
use rusqlite::Connection;
use std::{fs, io::Read, path::PathBuf};

fn bytes<const N: usize>(dir: &Path, name: &str) -> [u8; N] {
    fs::read(dir.join(name)).unwrap().try_into().unwrap()
}

fn command() {
    let mut go = [0];
    std::io::stdin().read_exact(&mut go).unwrap();
    assert_eq!(go, [1]);
}

fn publish(vault: &Connection, p: GroupRecoveryPoint, revision: u64, mac_key: &[u8; 32]) {
    vault
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS point(revision,grp,generation,fingerprint,active,remaining,tag)",
            )
            .unwrap();
    vault
            .execute(
                "INSERT OR REPLACE INTO point(rowid,revision,grp,generation,fingerprint,active,remaining,tag) VALUES(1,?7,?1,?2,?3,?4,?5,?6)",
                rusqlite::params![
                    p.group,
                    p.key.generation,
                    p.key.fingerprint,
                    p.active,
                    p.remaining,
                    p.vault_tag(revision, mac_key),revision
                ],
            )
            .unwrap();
}

#[test]
#[ignore = "child process of the STM32 center restart fixture"]
#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn center_process() {
    let dir = PathBuf::from(std::env::var_os("OPENIEC_CENTER_DIR").unwrap());
    let phase = std::env::var("OPENIEC_CENTER_PHASE").unwrap();
    let restored = matches!(
        phase.as_str(),
        "restore" | "refuse" | "send-and-stop" | "redeliver"
    );
    let kind = if std::env::var("OPENIEC_CENTER_STREAM").unwrap() == "goose" {
        SessionKind::Goose
    } else {
        SessionKind::SampledValues
    };
    let root = bytes(&dir, "root");
    let boot: [u8; 16] = bytes(&dir, "boot");
    let mac_key = bytes(&dir, "vault-mac");
    let a = dir.join("authority");
    let w = dir.join("witness");
    let vault = Connection::open(dir.join("vault.sqlite")).unwrap();
    let mut center = if restored {
        let enrolled = bytes(&dir, "group");
        let recovered = GroupKeyStore::recover_anchored(
            &a,
            &w,
            enrolled,
            &mac_key,
            || Ok(u64::from_be_bytes(bytes(&dir, "anchor"))),
            || {
                Ok(vault.query_row(
                    "SELECT revision,grp,generation,fingerprint,active,remaining,tag FROM point",
                    [],
                    |r| {
                        Ok((
                            r.get(0)?,
                            GroupRecoveryPoint {
                                group: r.get(1)?,
                                key: GroupKeyId {
                                    generation: r.get(2)?,
                                    fingerprint: r.get(3)?,
                                },
                                active: r.get(4)?,
                                remaining: r.get(5)?,
                            },
                            r.get(6)?,
                        ))
                    },
                )?)
            },
        );
        if phase == "refuse" {
            assert!(matches!(
                recovered,
                Err(openiec61850_r_session::sqlite_epochs::EpochStoreError::RolledBack)
            ));
            println!("CENTER REFUSED checkpoint ahead of anchor");
            return;
        }
        recovered.unwrap()
    } else {
        let mut c = GroupKeyStore::provision_guarded(&a, &w).unwrap();
        fs::write(dir.join("group"), c.group_id().unwrap()).unwrap();
        c.issue(0, 128, |_, s| {
            fs::write(dir.join("traffic1"), s).unwrap();
            Ok(())
        })
        .unwrap();
        publish(&vault, c.recovery_point().unwrap(), 1, &mac_key);
        fs::write(dir.join("anchor"), 1u64.to_be_bytes()).unwrap();
        drop(c);
        fs::copy(&a, dir.join("backup-a")).unwrap();
        fs::copy(&w, dir.join("backup-w")).unwrap();
        GroupKeyStore::open_guarded(&a, &w, 1).unwrap()
    };
    let (id, active) = center.current().unwrap();
    assert!(active);
    assert_eq!(id.generation, if restored { 2 } else { 1 });
    let traffic = Delivered {
        spi: id.generation,
        secret: bytes(&dir, if restored { "traffic2" } else { "traffic1" }),
    };
    assert!(center.bind(id, &traffic.secret).is_ok());
    let management = UdpSocket::bind("192.168.77.1:12012").unwrap();
    management.connect("192.168.77.2:12011").unwrap();
    management
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    if phase == "redeliver" {
        let saved: enrollment::Offer = bytes(&dir, "pending-offer");
        assert_eq!(management.send(&saved).unwrap(), saved.len());
        return;
    }
    let request = || {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut buf = [0; 256];
        while Instant::now() < deadline {
            let _ = management.send(&[]);
            if let Ok(n) = management.recv(&mut buf)
                && let Ok(req) = enrollment::Request::try_from(&buf[..n])
                && enrollment::authenticate(&root, &req).is_ok()
                && req[4..20] == boot
            {
                return req;
            }
        }
        panic!("no authenticated board request");
    };
    if restored {
        fs::write(dir.join("restored"), []).unwrap();
        request();
        management
            .send(&fs::read(dir.join("old-offer")).unwrap())
            .unwrap();
        command();
    }
    let offer = make_offer(&root, &request(), &traffic, kind);
    if phase == "send-and-stop" {
        let mut pending = fs::File::create(dir.join("pending-offer")).unwrap();
        pending.write_all(&offer).unwrap();
        pending.sync_all().unwrap();
    }
    assert_eq!(management.send(&offer).unwrap(), offer.len());
    if phase == "send-and-stop" {
        fs::write(dir.join("offer-sent"), []).unwrap();
        command();
        panic!("unexpected continuation after sending offer");
    }
    if !restored {
        fs::write(dir.join("old-offer"), offer).unwrap();
        command();
        center.revoke(id).unwrap();
        center
            .issue(1, 128, |_, s| {
                fs::write(dir.join("traffic2"), s).unwrap();
                Ok(())
            })
            .unwrap();
        publish(&vault, center.recovery_point().unwrap(), 2, &mac_key);
        if phase == "interrupt" {
            fs::write(dir.join("point-committed"), []).unwrap();
            command(); // Parent kills this process while its input remains open.
            panic!("unexpected continuation");
        }
        let mut anchor = fs::File::create(dir.join("anchor")).unwrap();
        anchor.write_all(&2u64.to_be_bytes()).unwrap();
        anchor.sync_all().unwrap();
        drop(anchor);
        if phase == "after-anchor" {
            fs::write(dir.join("anchor-committed"), []).unwrap();
            command();
            panic!("unexpected continuation after anchor commit");
        }
    }
}

#[test]
#[ignore = "requires missed-revoke SRAM firmware and the isolated STM32 Ethernet link"]
fn stm32_center_process_restart() {
    scenario(Stop::Orderly);
}

#[test]
#[ignore = "requires missed-revoke SRAM firmware and the isolated STM32 Ethernet link"]
fn stm32_center_publication_crash() {
    scenario(Stop::BeforeAnchor);
}

#[test]
#[ignore = "requires missed-revoke SRAM firmware and the isolated STM32 Ethernet link"]
fn stm32_center_anchor_crash() {
    scenario(Stop::AfterAnchor);
}

#[test]
#[ignore = "requires missed-revoke SRAM firmware and the isolated STM32 Ethernet link"]
fn stm32_center_offer_crash() {
    scenario(Stop::AfterOffer);
}

#[test]
#[ignore = "requires missed-revoke SRAM firmware and the isolated STM32 Ethernet link"]
fn stm32_center_lost_offer_crash() {
    scenario(Stop::LostOffer);
}

#[derive(Clone, Copy, PartialEq)]
enum Stop {
    Orderly,
    BeforeAnchor,
    AfterAnchor,
    AfterOffer,
    LostOffer,
}

#[allow(clippy::too_many_lines, reason = "Keep the ordered steps together")]
fn scenario(stop: Stop) {
    let mut board = Board::connect();
    board.management = UdpSocket::bind("127.0.0.1:0").unwrap();
    for (stream, kind) in [
        ("goose", SessionKind::Goose),
        ("sv", SessionKind::SampledValues),
    ] {
        let dir = std::env::temp_dir().join(format!(
            "openiec-center-process-{}-{stream}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let mut mac = [0; 32];
        getrandom::getrandom(&mut mac).unwrap();
        for (name, value) in [
            ("root", &board.root[..]),
            ("boot", &board.boot[..]),
            ("vault-mac", &mac[..]),
        ] {
            fs::write(dir.join(name), value).unwrap();
        }
        let launch = |phase| {
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "gdoi::missed_board::restarted_center::center_process",
                    "--ignored",
                    "--nocapture",
                ])
                .env("OPENIEC_CENTER_DIR", &dir)
                .env("OPENIEC_CENTER_PHASE", phase)
                .env("OPENIEC_CENTER_STREAM", stream)
                .stdin(Stdio::piped())
                .spawn()
                .unwrap()
        };
        let packet = |board: &Board, spi, seq| {
            board.send(
                &Delivered {
                    spi,
                    secret: bytes(&dir, if spi == 1 { "traffic1" } else { "traffic2" }),
                },
                kind,
                seq,
            );
        };
        let mut old = launch(match stop {
            Stop::Orderly | Stop::AfterOffer | Stop::LostOffer => "initial",
            Stop::BeforeAnchor => "interrupt",
            Stop::AfterAnchor => "after-anchor",
        });
        board.expect("BOARD INSTALLED 1");
        packet(&board, 1, 1);
        board.expect("BOARD ACCEPT 1 1");
        board.phy(b'D', "BOARD PHY DOWN");
        old.stdin.as_mut().unwrap().write_all(&[1]).unwrap();
        if matches!(stop, Stop::BeforeAnchor | Stop::AfterAnchor) {
            let marker = if stop == Stop::AfterAnchor {
                "anchor-committed"
            } else {
                "point-committed"
            };
            let until = Instant::now() + Duration::from_secs(8);
            while !dir.join(marker).exists() {
                assert!(Instant::now() < until && old.try_wait().unwrap().is_none());
                std::thread::sleep(Duration::from_millis(5));
            }
            old.kill().unwrap();
            assert!(!old.wait().unwrap().success());
            let observed = u64::from_be_bytes(bytes(&dir, "anchor"));
            assert_eq!(observed, if stop == Stop::AfterAnchor { 2 } else { 1 });
            println!("Killed center with durable anchor {observed}, PHY down");
        } else {
            assert!(old.wait().unwrap().success());
        }
        if stop == Stop::BeforeAnchor {
            // Capture the independently committed authority/witness state for explicit repair.
            let expected =
                GroupKeyStore::open_guarded(&dir.join("authority"), &dir.join("witness"), 2)
                    .unwrap()
                    .recovery_point()
                    .unwrap();
            assert!(launch("refuse").wait().unwrap().success());
            board.phy(b'U', "BOARD PHY UP");
            board.management = UdpSocket::bind("192.168.77.1:12012").unwrap();
            board.management.connect("192.168.77.2:12011").unwrap();
            board.await_network();
            board.expect("BOARD LEASE EXPIRED");
            packet(&board, 1, 2);
            board.expect("BOARD CLOSED");
            packet(&board, 2, 1);
            board.expect("BOARD CLOSED");
            board.management = UdpSocket::bind("127.0.0.1:0").unwrap();
            // The operator approves this exact pending publication from the two live ledgers.
            let vault = Connection::open(dir.join("vault.sqlite")).unwrap();
            let (revision, tag): (u64, [u8; 32]) = vault
                .query_row("SELECT revision,tag FROM point", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            assert_eq!(revision, 2);
            assert_eq!(tag, expected.vault_tag(revision, &mac));
            fs::write(dir.join("anchor"), revision.to_be_bytes()).unwrap();
        }
        fs::copy(dir.join("backup-a"), dir.join("authority")).unwrap();
        fs::copy(dir.join("backup-w"), dir.join("witness")).unwrap();
        let mut new = launch(if matches!(stop, Stop::AfterOffer | Stop::LostOffer) {
            "send-and-stop"
        } else {
            "restore"
        });
        let until = Instant::now() + Duration::from_secs(10);
        while !dir.join("restored").exists() {
            assert!(Instant::now() < until && new.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(10));
        }
        if stop != Stop::BeforeAnchor {
            board.phy(b'U', "BOARD PHY UP");
        }
        board.expect("BOARD REFUSED OFFER");
        if stop == Stop::LostOffer {
            board.phy(b'L', "BOARD LOSS ARMED");
        }
        new.stdin.as_mut().unwrap().write_all(&[1]).unwrap();
        if matches!(stop, Stop::AfterOffer | Stop::LostOffer) {
            let until = Instant::now() + Duration::from_secs(8);
            while !dir.join("offer-sent").exists() {
                assert!(Instant::now() < until && new.try_wait().unwrap().is_none());
                std::thread::sleep(Duration::from_millis(5));
            }
            new.kill().unwrap();
            assert!(!new.wait().unwrap().success());
        }
        if stop == Stop::LostOffer {
            board.expect("BOARD OFFER DROPPED");
            assert!(launch("redeliver").wait().unwrap().success());
        }
        board.expect("BOARD INSTALLED 2");
        if stop == Stop::AfterOffer {
            packet(&board, 2, 0);
            board.expect("BOARD ACCEPT 2 0");
            assert!(launch("redeliver").wait().unwrap().success());
            board.expect("BOARD DUPLICATE OFFER 2");
            packet(&board, 2, 0);
            board.expect("BOARD REFUSED DATA");
        } else if stop != Stop::LostOffer {
            assert!(new.wait().unwrap().success());
        }
        // wait also returns the cached status of an already reaped child.
        new.wait().unwrap();
        packet(&board, 1, 2);
        board.expect("BOARD STALE 2");
        packet(&board, 2, 1);
        board.expect("BOARD ACCEPT 2 1");
        println!(
            "STM32 {stream}: center {} -> {}, vault revision 2, old offer and packet refused, new packet accepted",
            old.id(),
            new.id()
        );
        fs::remove_dir_all(dir).unwrap();
        if stream == "goose" {
            board.expect("BOARD LEASE EXPIRED");
        }
    }
}
