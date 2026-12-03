//! Durable GMAC-64 issuance, bounded verification and restart acceptance.
#![cfg(all(feature = "host-group-keys", any(windows, unix)))]
use openiec61850_r_session::{
    sqlite_epochs::{EpochStoreError, group_keys::GroupKeyStore},
    *,
};
use std::{fs, path::PathBuf};
struct Database(PathBuf);
impl Drop for Database {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
#[test]
#[allow(
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    reason = "Bounded field or fixture width. Keep the ordered steps together"
)]
fn issued_key_survives_restart_and_stale_handles_cannot_resume() {
    let file = Database(std::env::temp_dir().join(format!(
            "openiec-group-{}-{}.sqlite",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    let mut admin = GroupKeyStore::provision(&file.0).unwrap();
    let mut key = [0; 32];
    let id = admin
        .issue(0, 3, |_, bytes| {
            key.copy_from_slice(bytes);
            Ok(())
        })
        .unwrap();
    let worker = GroupKeyStore::open(&file.0, 1).unwrap();
    let p = worker.bind(id, &key).unwrap();
    assert!(
        admin
            .issue(1, 1, |_, _| Err(EpochStoreError::InvalidState))
            .is_err()
    );
    assert_eq!(admin.current().unwrap(), (id, true));
    for (i, kind) in [SessionKind::Goose, SessionKind::SampledValues]
        .into_iter()
        .enumerate()
    {
        let header = SessionHeader {
            kind,
            key_id: id.generation,
            sequence: 0,
            time_of_next_key: 0,
            time_to_next_key: 0,
        };
        let payload = Payload {
            kind,
            simulation: false,
            app_id: 11,
            apdu: b"test",
        };
        let limits = SessionLimits::default();
        let mut out = [0; 128];
        let mut scratch = [0; 128];
        let mut sender = SessionSender::new(header, [i as u8; 8], &mut out);
        sender
            .prepare(&[payload], &p, limits, &mut scratch)
            .unwrap();
        let packet = sender.pending().unwrap();
        assert_eq!(packet[packet.len() - 10..packet.len() - 8], [0x85, 8]);
        assert_eq!(
            decode_into_with_profile(
                packet,
                &p,
                SessionWireProfile::DEFAULT,
                limits,
                &mut scratch
            )
            .unwrap()
            .payloads
            .next()
            .unwrap(),
            payload
        );
    }
    drop(admin);
    let admin = GroupKeyStore::open(&file.0, 1).unwrap();
    let fresh = admin.bind(id, &key).unwrap();
    assert_eq!(
        fresh.verify_gmac64(&[0; 12], b"invalid", &[0; 8]),
        Err(SessionError::Authentication)
    );
    assert_eq!(
        p.verify_gmac64(&[0; 12], b"invalid", &[0; 8]),
        Err(SessionError::Key)
    );
    drop(fresh);
    admin.revoke(id).unwrap();
    drop(admin);
    let mut admin = GroupKeyStore::open(&file.0, 1).unwrap();
    assert_eq!(admin.current().unwrap(), (id, false));
    assert!(admin.bind(id, &key).is_err());
    assert_eq!(p.gmac(&[0; 12], b"revoked"), Err(SessionError::Key));
    let mut next = [0; 32];
    let rotated = admin
        .issue(1, 1, |_, bytes| {
            next.copy_from_slice(bytes);
            Ok(())
        })
        .unwrap();
    assert_ne!(key, next);
    assert!(admin.revoke(id).is_err());
    assert!(admin.bind(rotated, &key).is_err());
    assert!(admin.bind(rotated, &next).is_ok());
    assert_eq!(p.gmac(&[0; 12], b"old"), Err(SessionError::Key));
    assert!(GroupKeyStore::open(&file.0, 3).is_err());
    let previous = worker.bind(rotated, &next).unwrap();
    assert!(
        admin
            .issue(1, 1, |_, _| panic!("stale issuer reached vault"))
            .is_err()
    );
    let third = admin.issue(2, 1, |_, _| Ok(())).unwrap();
    assert_eq!(third.generation, 3);
    assert!(previous.gmac(&[1; 12], b"rotated").is_err());
}

#[test]
fn vault_point_restores_revocation_after_both_databases_rewind() {
    let path = |name| {
        Database(std::env::temp_dir().join(format!("openiec-vault-{}-{name}", std::process::id())))
    };
    let (a, w, ba, bw) = (path("a"), path("w"), path("ba"), path("bw"));
    let mut store = GroupKeyStore::provision_guarded(&a.0, &w.0).unwrap();
    let mut key = [0; 32];
    let id = store
        .issue(0, 2, |_, k| {
            key.copy_from_slice(k);
            Ok(())
        })
        .unwrap();
    let stale = store.recovery_point().unwrap();
    drop(store);
    fs::copy(&a.0, &ba.0).unwrap();
    fs::copy(&w.0, &bw.0).unwrap();
    let store = GroupKeyStore::open_guarded(&a.0, &w.0, 1).unwrap();
    assert_eq!(
        store
            .bind(id, &key)
            .unwrap()
            .verify_gmac64(&[0; 12], b"x", &[0; 8]),
        Err(SessionError::Authentication)
    );
    store.revoke(id).unwrap();
    let current = store.recovery_point().unwrap();
    assert_eq!(current.remaining, 1);
    drop(store);
    fs::copy(&ba.0, &a.0).unwrap();
    // A later refusal by the witness must roll back the primary update.
    let mut mixed = stale;
    mixed.remaining = 0;
    assert!(GroupKeyStore::recover_from_vault(&a.0, &w.0, mixed).is_err());
    fs::copy(&bw.0, &w.0).unwrap();
    let before = GroupKeyStore::open_guarded(&a.0, &w.0, 1).unwrap();
    assert!(before.recovery_point().unwrap() == stale);
    drop(before);
    let restored = GroupKeyStore::recover_from_vault(&a.0, &w.0, current).unwrap();
    assert!(restored.recovery_point().unwrap() == current);
    assert!(restored.bind(id, &key).is_err());
}

#[test]
fn vault_mac_uses_live_external_head_with_both_writers_fenced() {
    use rusqlite::Connection;
    let path = |name| {
        Database(std::env::temp_dir().join(format!("openiec-fenced-{}-{name}", std::process::id())))
    };
    let (a, w, head, record) = (path("a"), path("w"), path("head"), path("record"));
    let mut store = GroupKeyStore::provision_guarded(&a.0, &w.0).unwrap();
    let mut secret = [0; 32];
    let id = store
        .issue(0, 2, |_, k| {
            secret.copy_from_slice(k);
            Ok(())
        })
        .unwrap();
    let point = store.recovery_point().unwrap();
    let head = Connection::open(&head.0).unwrap();
    head.execute_batch("CREATE TABLE head(revision INTEGER); INSERT INTO head VALUES(2)")
        .unwrap();
    let vault = Connection::open(&record.0).unwrap();
    vault
        .execute_batch("CREATE TABLE record(remaining INTEGER,tag BLOB)")
        .unwrap();
    let key = [42; 32];
    let old = point.vault_tag(1, &key);
    vault
        .execute("INSERT INTO record VALUES(2,?1)", [old])
        .unwrap();
    let raw_witness = Connection::open(&w.0).unwrap();
    raw_witness.busy_timeout(std::time::Duration::ZERO).unwrap();
    let mut recover = || {
        GroupKeyStore::recover_verified(&a.0, &w.0, point.group, &key, || {
            assert!(store.revoke(id).unwrap_err().is_contention());
            assert!(
                store
                    .issue(1, 1, |_, _| panic!("writer entered vault"))
                    .unwrap_err()
                    .is_contention()
            );
            assert_eq!(
                store
                    .bind(id, &secret)
                    .unwrap()
                    .verify_gmac64(&[0; 12], b"x", &[0; 8]),
                Err(SessionError::Key)
            );
            let err = raw_witness
                .execute("UPDATE anchor SET remaining=0", [])
                .unwrap_err();
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::DatabaseBusy)
            );
            let revision = head.query_row("SELECT revision FROM head", [], |r| r.get(0))?;
            let (remaining, tag) =
                vault.query_row("SELECT remaining,tag FROM record", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            Ok((
                revision,
                openiec61850_r_session::sqlite_epochs::group_keys::GroupRecoveryPoint {
                    remaining,
                    ..point
                },
                tag,
            ))
        })
    };

    assert!(matches!(recover(), Err(EpochStoreError::InvalidState)));
    let tag = point.vault_tag(2, &key);
    vault
        .execute("UPDATE record SET remaining=1,tag=?1", [tag])
        .unwrap();
    assert!(matches!(recover(), Err(EpochStoreError::InvalidState)));
    vault.execute("UPDATE record SET remaining=2", []).unwrap();
    assert!(recover().unwrap().recovery_point().unwrap() == point);
    store.revoke(id).unwrap();
}

#[test]
fn restored_vault_revision_requires_matching_independent_anchor() {
    use rusqlite::Connection;
    let path = |name| {
        Database(std::env::temp_dir().join(format!("openiec-anchor-{}-{name}", std::process::id())))
    };
    let (a, w, head, copy, anchor) = (
        path("a"),
        path("w"),
        path("head"),
        path("copy"),
        path("anchor"),
    );
    let mut store = GroupKeyStore::provision_guarded(&a.0, &w.0).unwrap();
    let id = store.issue(0, 2, |_, _| Ok(())).unwrap();
    let active = store.recovery_point().unwrap();
    let key = [71; 32];
    let db = Connection::open(&head.0).unwrap();
    db.execute_batch("CREATE TABLE record(revision INTEGER,active INTEGER,tag BLOB)")
        .unwrap();
    db.execute(
        "INSERT INTO record VALUES(1,1,?1)",
        [active.vault_tag(1, &key)],
    )
    .unwrap();
    drop(db);
    fs::copy(&head.0, &copy.0).unwrap();
    store.revoke(id).unwrap();
    let revoked = store.recovery_point().unwrap();
    drop(store);
    let db = Connection::open(&head.0).unwrap();
    db.execute(
        "UPDATE record SET revision=2,active=0,tag=?1",
        [revoked.vault_tag(2, &key)],
    )
    .unwrap();
    drop(db);
    let anchor_db = Connection::open(&anchor.0).unwrap();
    anchor_db
        .execute_batch("CREATE TABLE head(revision INTEGER); INSERT INTO head VALUES(2)")
        .unwrap();
    let recover = || {
        GroupKeyStore::recover_anchored(
            &a.0,
            &w.0,
            active.group,
            &key,
            || Ok(anchor_db.query_row("SELECT revision FROM head", [], |row| row.get(0))?),
            || {
                Ok(Connection::open_with_flags(
                    &head.0,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?
                .query_row(
                    "SELECT revision,active,tag FROM record",
                    [],
                    |row| {
                        Ok((
                            row.get(0)?,
                            openiec61850_r_session::sqlite_epochs::group_keys::GroupRecoveryPoint {
                                active: row.get(1)?,
                                ..active
                            },
                            row.get(2)?,
                        ))
                    },
                )?)
            },
        )
    };
    assert!(recover().unwrap().recovery_point().unwrap() == revoked);
    fs::copy(&copy.0, &head.0).unwrap();
    assert!(matches!(recover(), Err(EpochStoreError::RolledBack)));
    anchor_db.execute("DELETE FROM head", []).unwrap();
    assert!(recover().is_err());
    assert!(
        GroupKeyStore::open_guarded(&a.0, &w.0, 1)
            .unwrap()
            .recovery_point()
            .unwrap()
            == revoked
    );
}

#[test]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    reason = "Bounded field or fixture width. Keep the ordered steps together. Nonnegative fixture or field"
)]
fn fleet_enrollment_after_pairwise_root_replacement() {
    use enrollment::Attempt;
    use grant_channel::Receiver;
    use rusqlite::Connection;
    use std::{env, path::Path, process::Command};
    use zeroize::Zeroizing;

    const CHILD: &str = "OPENIEC_TEST_FLEET_VAULT";
    const NAME: &str = "fleet_enrollment_after_pairwise_root_replacement";
    let exercise = |dir: &Path, restarted: bool| {
        let vault = Connection::open_with_flags(
            dir.join("vault"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let store =
            GroupKeyStore::open_guarded(&dir.join("group"), &dir.join("witness"), 1).unwrap();
        let (id, active) = store.current().unwrap();
        assert!(active);
        let mut channels = Vec::new();
        for device in [1, 2] {
            let root: [u8; 32] = vault
                .query_row("SELECT root FROM devices WHERE id=?1", [device], |r| {
                    r.get(0)
                })
                .unwrap();
            let boot = [device as u8; 16];
            if restarted && device == 1 {
                let retired = Attempt::new(&[1; 32], boot, 1);
                assert!(matches!(
                    store.offer_enrollment(&root, retired.request(), 0, |_| panic!(
                        "retired root reached traffic vault"
                    )),
                    Err(SessionError::Authentication)
                ));
            }
            let device_root = [if device == 1 && restarted {
                3
            } else {
                device as u8
            }; 32];
            let attempt = Attempt::new(&device_root, boot, if restarted { 2 } else { 1 });
            let (offer, authority) = store
                .offer_enrollment(&root, attempt.request(), 0, |requested| {
                    assert_eq!(requested, id);
                    Ok(Zeroizing::new(
                        vault
                            .query_row(
                                "SELECT secret FROM traffic WHERE fingerprint=?1",
                                [requested.fingerprint],
                                |r| r.get(0),
                            )
                            .unwrap(),
                    ))
                })
                .unwrap();
            let creds = attempt.finish(&device_root, &offer).unwrap();
            let mut receiver =
                Receiver::new(&creds.session, creds.group, creds.generation, creds.traffic);
            let request = receiver.poll(0).unwrap().unwrap();
            channels.push((authority, receiver, request));
        }
        let other_request = channels[1].2;
        assert!(
            channels[0]
                .0
                .respond(&other_request, || panic!("foreign grant charged"))
                .is_err()
        );
        for (index, (mut authority, mut receiver, request)) in channels.into_iter().enumerate() {
            let path = dir.join(format!("old-grant-{index}"));
            if restarted {
                let old = fs::read(&path).unwrap().try_into().unwrap();
                assert!(receiver.receive(1, &old).is_err());
            }
            let grant = authority
                .respond(&request, || store.reserve_receiver_block(id).is_ok())
                .unwrap();
            receiver.receive(2, &grant).unwrap();
            if !restarted {
                fs::write(path, grant).unwrap();
            }
        }
    };
    if let Some(dir) = env::var_os(CHILD) {
        exercise(
            Path::new(&dir),
            env::var_os("OPENIEC_TEST_FLEET_RESTARTED").is_some(),
        );
        return;
    }
    let dir = env::temp_dir().join(format!("openiec-fleet-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let vault = Connection::open(dir.join("vault")).unwrap();
    vault.execute_batch("CREATE TABLE devices(id INTEGER PRIMARY KEY,root BLOB); CREATE TABLE traffic(fingerprint BLOB PRIMARY KEY,secret BLOB)").unwrap();
    for device in [1_u8, 2] {
        vault
            .execute(
                "INSERT INTO devices VALUES(?1,?2)",
                rusqlite::params![device, [device; 32]],
            )
            .unwrap();
    }
    let mut store =
        GroupKeyStore::provision_guarded(&dir.join("group"), &dir.join("witness")).unwrap();
    store
        .issue(0, 1024, |id, secret| {
            vault
                .execute(
                    "INSERT INTO traffic VALUES(?1,?2)",
                    rusqlite::params![id.fingerprint, secret],
                )
                .unwrap();
            Ok(())
        })
        .unwrap();
    drop(store);
    for restart in [false, true] {
        let mut child = Command::new(env::current_exe().unwrap());
        child
            .args(["--exact", NAME])
            .env(CHILD, &dir)
            .env_remove("OPENIEC_TEST_FLEET_RESTARTED");
        if restart {
            assert_eq!(
                vault
                    .execute(
                        "UPDATE devices SET root=?1 WHERE id=1 AND root=?2",
                        rusqlite::params![[3_u8; 32], [1_u8; 32]]
                    )
                    .unwrap(),
                1
            );
            child.env("OPENIEC_TEST_FLEET_RESTARTED", "1");
        }
        assert!(child.status().unwrap().success());
    }
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}
