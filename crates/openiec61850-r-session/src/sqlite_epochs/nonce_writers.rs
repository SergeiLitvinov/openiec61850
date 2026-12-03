//! Durability regressions for already-open stores and independent publisher processes.
use super::{tests::Directory, *};
use std::{collections::BTreeSet, env, fs, path::PathBuf, process::Command, thread, time::Instant};

#[test]
fn changed_journal_mode_refuses_allocator_and_checkpoint_commits() {
    let directory = Directory::new("journal-switch");
    let path = directory.0.join("epochs.sqlite");
    let checkpoint = directory.0.join("checkpoint.sqlite");
    let mut store = SqliteNonceEpochs::provision(&path).unwrap();
    let mut witness = SqliteNonceCheckpoint::provision(&checkpoint).unwrap();
    for db in [&path, &checkpoint] {
        let other = Connection::open(db).unwrap();
        let mode: std::string::String = other
            .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }
    assert!(matches!(
        store.reserve(),
        Err(EpochStoreError::InvalidState)
    ));
    assert!(matches!(
        witness.advance(1),
        Err(EpochStoreError::InvalidState)
    ));
    assert_eq!(SqliteNonceEpochs::read(&store.connection).unwrap(), 0);
    assert_eq!(SqliteNonceCheckpoint::read(&witness.0).unwrap(), 0);
    drop((store, witness));
    for db in [&path, &checkpoint] {
        let other = Connection::open(db).unwrap();
        let mode: std::string::String = other
            .query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
    }
    let mut guarded = SqliteNonceEpochs::open(&path)
        .unwrap()
        .with_checkpoint(SqliteNonceCheckpoint::open(&checkpoint).unwrap());
    assert_eq!(
        guarded.reserve().unwrap().unwrap().reserve_epoch().unwrap(),
        Some(1_u64.to_be_bytes())
    );
}

#[test]
#[allow(clippy::chunks_exact_to_as_chunks, reason = "Keep slice iteration")]
fn independent_publishers_share_one_nonce_namespace() {
    const WORKER: &str = "OPENIEC61850_TEST_NONCE_WORKER";
    const COUNT: usize = 32;
    if let Some(output) = env::var_os(WORKER) {
        let output = PathBuf::from(output);
        let dir = output.parent().unwrap();
        let mut store = SqliteNonceEpochs::open(&dir.join("epochs.sqlite"))
            .unwrap()
            .with_checkpoint(SqliteNonceCheckpoint::open(&dir.join("checkpoint.sqlite")).unwrap());
        let deadline = Instant::now() + Duration::from_secs(45);
        fs::write(&output, []).unwrap();
        while !dir.join("start").exists() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
        let mut issued = std::vec::Vec::new();
        while issued.len() < COUNT * 8 {
            assert!(Instant::now() < deadline);
            match store.recover_and_reserve() {
                Ok(Some(mut token)) => {
                    issued.extend(token.reserve_epoch().unwrap().unwrap());
                    assert!(token.reserve_epoch().unwrap().is_none());
                }
                Ok(None) | Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack)) => {
                    thread::yield_now();
                }
                Err(
                    CheckpointedEpochError::Checkpoint(err) | CheckpointedEpochError::Store(err),
                ) if err.is_contention() => thread::yield_now(),
                Err(error) => panic!("{error:?}"),
            }
        }
        fs::write(output, issued).unwrap();
        return;
    }
    let directory = Directory::new("publishers");
    let path = directory.0.join("epochs.sqlite");
    let checkpoint = directory.0.join("checkpoint.sqlite");
    drop(SqliteNonceEpochs::provision(&path).unwrap());
    drop(SqliteNonceCheckpoint::provision(&checkpoint).unwrap());
    let mut workers: std::vec::Vec<_> = (0..4).map(|index| {
        let output = directory.0.join(std::format!("{index}"));
        let child = Command::new(env::current_exe().unwrap()).args(["--exact", "sqlite_epochs::nonce_writers::independent_publishers_share_one_nonce_namespace"]).env(WORKER, &output).spawn().unwrap();
        (child, output)
    }).collect();
    let deadline = Instant::now() + Duration::from_secs(30);
    while workers.iter().any(|(_, path)| !path.exists()) {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    }
    let start = directory.0.join("start");
    fs::write(&start, []).unwrap();
    let mut unique = BTreeSet::new();
    for (mut child, output) in workers.drain(..) {
        assert!(child.wait().unwrap().success());
        let issued = fs::read(&output).unwrap();
        assert_eq!(issued.len(), COUNT * 8);
        for prefix in issued.chunks_exact(8) {
            assert!(unique.insert(u64::from_be_bytes(prefix.try_into().unwrap())));
        }
        fs::remove_file(output).unwrap();
    }
    fs::remove_file(start).unwrap();
    let mut reopened = SqliteNonceEpochs::open(&path)
        .unwrap()
        .with_checkpoint(SqliteNonceCheckpoint::open(&checkpoint).unwrap());
    let prefix = reopened
        .recover_and_reserve()
        .unwrap()
        .unwrap()
        .reserve_epoch()
        .unwrap()
        .unwrap();
    assert!(u64::from_be_bytes(prefix) > *unique.last().unwrap());
}
#[cfg(feature = "rustcrypto")]
mod external_restore {
    use super::*;
    use crate::{
        Encryption, Payload, SecurityProfile, SessionHeader, SessionKind, SessionLimits,
        SessionSender, SessionWireProfile, Signature, rustcrypto::RustCryptoKey,
    };
    use std::cell::Cell;

    // Reopen on each call so successful answers always reflect committed external state.
    struct Authority<'a> {
        path: &'a Path,
        fault: &'a Cell<Fault>,
    }
    #[derive(Clone, Copy, PartialEq)]
    enum Fault {
        None,
        Race,
        OfflineAtAdvance,
        LoseReply,
    }
    impl ExternalNonceCounter for Authority<'_> {
        fn watermark(&mut self) -> Result<u64, EpochStoreError> {
            let db = SqliteNonceCheckpoint::open(self.path)?;
            SqliteNonceCheckpoint::read(&db.0)
        }
    }
    impl NonceEpochCheckpoint for Authority<'_> {
        type Error = EpochStoreError;
        fn advance(&mut self, candidate: u64) -> Result<bool, EpochStoreError> {
            let fault = self.fault.replace(Fault::None);
            if fault == Fault::OfflineAtAdvance {
                return Err(EpochStoreError::File(std::io::ErrorKind::NotConnected));
            }
            let mut db = SqliteNonceCheckpoint::open(self.path)?;
            if fault == Fault::Race {
                assert!(db.advance(candidate)?);
            }
            let accepted = db.advance(candidate)?;
            if fault == Fault::LoseReply {
                assert!(accepted);
                return Err(EpochStoreError::File(std::io::ErrorKind::TimedOut));
            }
            Ok(accepted)
        }
    }

    fn packet_iv(mut token: ReservedNonceEpoch, kind: SessionKind) -> [u8; 12] {
        let key = RustCryptoKey::new(
            7,
            SecurityProfile {
                encryption: Encryption::Aes128Gcm,
                signature: Signature::None,
            },
            &[7; 16],
        )
        .unwrap();
        let mut bytes = [0; 128];
        let mut sender = SessionSender::with_reserved_epoch(
            SessionHeader {
                kind,
                sequence: 0,
                key_id: 7,
                time_of_next_key: 0,
                time_to_next_key: 0,
            },
            &key,
            SessionWireProfile::DEFAULT,
            &mut bytes,
            &mut token,
        )
        .unwrap()
        .unwrap();
        sender
            .prepare(
                &[Payload {
                    kind,
                    simulation: false,
                    app_id: 1,
                    apdu: if kind == SessionKind::Goose {
                        &[0x61, 0]
                    } else {
                        &[0x60, 0]
                    },
                }],
                &key,
                SessionLimits::default(),
                &mut [0; 128],
            )
            .unwrap();
        assert!(token.reserve_epoch().unwrap().is_none());
        sender.pending().unwrap()[27..39].try_into().unwrap()
    }

    #[test]
    #[ignore = "Requires isolated PostgreSQL authority; run tests/interop/run-postgres-nonce-test.py"]
    fn postgres_authority_survives_double_restore() {
        use super::postgres::PostgresNonceCounter;
        let dir = Directory::new("postgres-restore");
        let a = dir.0.join("epochs.sqlite");
        let c = dir.0.join("checkpoint.sqlite");
        let backup_a = dir.0.join("backup.sqlite");
        let backup_c = dir.0.join("backup-checkpoint.sqlite");
        drop(SqliteNonceEpochs::provision(&a).unwrap());
        drop(SqliteNonceCheckpoint::provision(&c).unwrap());
        let counter = |service: &str| {
            PostgresNonceCounter::new(
                env::var_os("OPENIEC61850_TEST_PSQL").unwrap().into(),
                service.into(),
            )
            .unwrap()
        };
        let open = |service| {
            SqliteNonceEpochs::open(&a)
                .unwrap()
                .with_checkpoint(SqliteNonceCheckpoint::open(&c).unwrap())
                .with_external_counter(counter(service))
        };
        let mut seen = BTreeSet::new();
        let mut issue = |kind, expected: u64| {
            let iv = packet_iv(open("writer").reserve().unwrap().unwrap(), kind);
            assert_eq!(&iv[..8], &expected.to_be_bytes());
            assert!(seen.insert(iv));
        };
        issue(SessionKind::Goose, 1);
        fs::copy(&a, &backup_a).unwrap();
        fs::copy(&c, &backup_c).unwrap();
        issue(SessionKind::SampledValues, 2);
        fs::copy(&backup_a, &a).unwrap();
        fs::copy(&backup_c, &c).unwrap();
        for service in ["bad_password", "unbound", "reader"] {
            assert!(matches!(
                open(service).reserve(),
                Err(CheckpointedEpochError::Checkpoint(_))
            ));
            assert_eq!(counter("reader").watermark().unwrap(), 2);
        }
        // Reader's attempted advance burned local epoch 3. Restore again.
        fs::copy(&backup_a, &a).unwrap();
        fs::copy(&backup_c, &c).unwrap();
        issue(SessionKind::SampledValues, 3);
        issue(SessionKind::Goose, 4);
        assert!(!counter("writer").advance(2).unwrap());
        assert_eq!(counter("reader").watermark().unwrap(), 4);
        let mut isolated = counter("other_key");
        assert_eq!(isolated.watermark().unwrap(), 0);
        assert!(isolated.advance(u64::MAX).unwrap());
        assert_eq!(isolated.watermark().unwrap(), u64::MAX);
        assert_eq!(counter("reader").watermark().unwrap(), 4);
        fs::remove_file(backup_c).unwrap();
    }

    #[test]
    #[ignore = "Requires synchronous PostgreSQL failover; run tests/interop/run-postgres-nonce-test.py"]
    fn postgres_failover_packets() {
        use super::postgres::PostgresNonceCounter;
        let first: u64 = env::var("OPENIEC61850_FIRST_EPOCH")
            .unwrap()
            .parse()
            .unwrap();
        const LIMIT: u64 = 9;
        let state = PathBuf::from(env::var_os("OPENIEC61850_SQLITE_STATE").unwrap());
        let allocator = state.join("epochs.sqlite");
        let checkpoint = state.join("checkpoint.sqlite");
        if first == 6 {
            drop(SqliteNonceEpochs::provision(&allocator).unwrap());
            drop(SqliteNonceCheckpoint::provision(&checkpoint).unwrap());
        }
        let counter = PostgresNonceCounter::new(
            env::var_os("OPENIEC61850_TEST_PSQL").unwrap().into(),
            "writer".into(),
        )
        .unwrap();
        let mut sender = SqliteNonceEpochs::open(&allocator)
            .unwrap()
            .with_epoch_limit(LIMIT)
            .with_checkpoint(SqliteNonceCheckpoint::open(&checkpoint).unwrap())
            .with_external_counter(counter);
        let result_path = env::var_os("OPENIEC61850_IV_RESULT").unwrap();
        if first >= 8 {
            assert_eq!(sender.local.store.observed_counter(), 6);
            assert_eq!(
                SqliteNonceCheckpoint::read(&sender.local.checkpoint.0).unwrap(),
                6
            );
            assert_eq!(sender.counter.watermark().unwrap(), first - 1);
        }
        if first > LIMIT {
            assert!(matches!(
                sender.reserve(),
                Err(CheckpointedEpochError::Store(EpochStoreError::Exhausted))
            ));
            assert_eq!(
                SqliteNonceEpochs::read(&sender.local.store.connection).unwrap(),
                6
            );
            assert_eq!(
                SqliteNonceCheckpoint::read(&sender.local.checkpoint.0).unwrap(),
                6
            );
            assert_eq!(sender.counter.watermark().unwrap(), LIMIT);
            fs::write(result_path, b"exhausted").unwrap();
            return;
        }
        if let Some(marker) = env::var_os("OPENIEC61850_REFUSED_EPOCH") {
            assert!(matches!(
                sender.reserve(),
                Err(CheckpointedEpochError::Checkpoint(_))
            ));
            fs::write(marker, b"unconfirmed").unwrap();
        }
        let mut ivs = std::vec::Vec::new();
        for (index, kind) in [SessionKind::Goose, SessionKind::SampledValues]
            .into_iter()
            .enumerate()
        {
            let iv = packet_iv(sender.reserve().unwrap().unwrap(), kind);
            assert_eq!(&iv[..8], &(first + index as u64).to_be_bytes());
            ivs.extend_from_slice(&iv);
            if first == 6 && index == 0 {
                // Both transactions committed; this isolated worker is the only local writer.
                fs::copy(&allocator, state.join("epochs.sqlite.snapshot")).unwrap();
                fs::copy(&checkpoint, state.join("checkpoint.sqlite.snapshot")).unwrap();
            }
        }
        fs::write(result_path, ivs).unwrap();
    }

    #[test]
    fn shared_epoch_budget_survives_competing_handles_and_double_restore() {
        let dir = Directory::new("bounded-issuance");
        let allocator = dir.0.join("allocator");
        let witness = dir.0.join("witness");
        let external = dir.0.join("external");
        drop(SqliteNonceEpochs::provision(&allocator).unwrap());
        drop(SqliteNonceCheckpoint::provision(&witness).unwrap());
        drop(SqliteNonceCheckpoint::provision(&external).unwrap());
        let backup_a = dir.0.join("backup-a");
        let backup_w = dir.0.join("backup-w");
        fs::copy(&allocator, &backup_a).unwrap();
        fs::copy(&witness, &backup_w).unwrap();
        let fault = Cell::new(Fault::None);
        let open = |limit| {
            SqliteNonceEpochs::open(&allocator)
                .unwrap()
                .with_epoch_limit(limit)
                .with_epoch_limit(u64::MAX)
                .with_checkpoint(SqliteNonceCheckpoint::open(&witness).unwrap())
                .with_external_counter(Authority {
                    path: &external,
                    fault: &fault,
                })
        };
        let exhausted = |result| {
            matches!(
                result,
                Err(CheckpointedEpochError::Store(EpochStoreError::Exhausted))
            )
        };
        assert!(exhausted(open(0).reserve()));
        {
            let mut goose = open(2);
            let mut sv = open(2);
            for (publisher, kind, expected) in [
                (&mut goose, SessionKind::Goose, 1_u64),
                (&mut sv, SessionKind::SampledValues, 2),
            ] {
                let iv = packet_iv(publisher.reserve().unwrap().unwrap(), kind);
                assert_eq!(&iv[..8], &expected.to_be_bytes());
            }
            assert!(exhausted(goose.reserve()));
        }
        fs::copy(&backup_a, &allocator).unwrap();
        fs::copy(&backup_w, &witness).unwrap();
        let mut restored = open(2);
        assert!(exhausted(restored.reserve()));
        assert_eq!(
            SqliteNonceEpochs::read(&restored.local.store.connection).unwrap(),
            0
        );
        assert_eq!(
            SqliteNonceCheckpoint::read(&restored.local.checkpoint.0).unwrap(),
            0
        );
        assert_eq!(restored.counter.watermark().unwrap(), 2);
    }

    #[test]
    fn simultaneous_local_restore_requires_external_commit_for_every_nonce() {
        let local = Directory::new("double-restore");
        let protected = Directory::new("external-counter");
        let allocator = local.0.join("epochs.sqlite");
        let checkpoint = local.0.join("checkpoint.sqlite");
        let authority = protected.0.join("checkpoint.sqlite");
        let offline = protected.0.join("offline");
        let a_backup = local.0.join("backup.sqlite");
        let c_backup = local.0.join("checkpoint-backup.sqlite");
        drop(SqliteNonceEpochs::provision(&allocator).unwrap());
        drop(SqliteNonceCheckpoint::provision(&checkpoint).unwrap());
        drop(SqliteNonceCheckpoint::provision(&authority).unwrap());
        let fault = Cell::new(Fault::None);
        let open = || {
            SqliteNonceEpochs::open(&allocator)
                .unwrap()
                .with_checkpoint(SqliteNonceCheckpoint::open(&checkpoint).unwrap())
                .with_external_counter(Authority {
                    path: &authority,
                    fault: &fault,
                })
        };
        let restore = || {
            fs::copy(&a_backup, &allocator).unwrap();
            fs::copy(&c_backup, &checkpoint).unwrap();
        };
        let mut seen = BTreeSet::new();
        let mut issue = |s: &mut ExternallyGuardedNonceEpochs<Authority<'_>>, kind, epoch: u64| {
            let iv = packet_iv(s.reserve().unwrap().unwrap(), kind);
            assert_eq!(&iv[..8], &epoch.to_be_bytes());
            assert!(seen.insert(iv));
        };
        issue(&mut open(), SessionKind::Goose, 1);
        fs::copy(&allocator, &a_backup).unwrap();
        fs::copy(&checkpoint, &c_backup).unwrap();
        issue(&mut open(), SessionKind::SampledValues, 2);
        restore();
        fs::rename(&authority, &offline).unwrap();
        let mut sender = open();
        assert!(matches!(
            sender.reserve(),
            Err(CheckpointedEpochError::Checkpoint(_))
        ));
        assert_eq!(sender.local.store.observed_counter(), 1);
        fs::rename(&offline, &authority).unwrap();
        fault.set(Fault::OfflineAtAdvance);
        assert!(matches!(
            sender.reserve(),
            Err(CheckpointedEpochError::Checkpoint(_))
        ));
        assert_eq!(sender.counter.watermark().unwrap(), 2);
        fault.set(Fault::LoseReply);
        assert!(matches!(
            sender.reserve(),
            Err(CheckpointedEpochError::Checkpoint(_))
        ));
        assert_eq!(sender.counter.watermark().unwrap(), 4);
        drop(sender);
        restore();
        let mut sender = open();
        fault.set(Fault::Race);
        assert!(matches!(
            sender.reserve(),
            Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack))
        ));
        issue(&mut sender, SessionKind::Goose, 6);
        issue(&mut sender, SessionKind::SampledValues, 7);
        drop(sender);
        restore();
        issue(&mut open(), SessionKind::Goose, 8);
        fs::remove_file(c_backup).unwrap();
    }
}
