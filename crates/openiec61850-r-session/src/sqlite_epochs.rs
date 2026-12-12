//! Optional host-local nonce epoch store with synchronous SQLite commits.
use crate::NonceEpochSource;
use rusqlite::{Connection, ErrorCode, OpenFlags, TransactionBehavior};
use std::{fs::OpenOptions, path::Path, time::Duration};
#[cfg(feature = "host-group-keys")]
pub mod group_keys;
pub mod postgres;
mod replay;
pub use replay::SqliteReplayCheckpoint;

/// Store error without implicit database paths or diagnostics.
#[derive(Debug)]
pub enum EpochStoreError {
    /// The database state or durability settings did not match the required format.
    InvalidState,
    /// The database counter is below an independently required or previously observed value.
    RolledBack,
    /// No prefix remains within the allocator's configured range.
    Exhausted,
    /// File provisioning failed.
    File(std::io::ErrorKind),
    /// SQLite refused the operation.
    Database(Option<ErrorCode>),
}
impl EpochStoreError {
    /// Whether SQLite reported temporary database contention.
    /// Replay operations can prepare the same packet again after contention clears.
    #[must_use]
    pub const fn is_contention(&self) -> bool {
        matches!(
            self,
            Self::Database(Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
        )
    }
}
impl From<rusqlite::Error> for EpochStoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Database(error.sqlite_error_code())
    }
}
impl core::fmt::Display for EpochStoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SQLite R-Session store: {self:?}")
    }
}
impl core::error::Error for EpochStoreError {}

/// A single committed prefix. Dropping it permanently burns the allocation.
/// Taking it for the sender performs no I/O and cannot yield it twice.
pub struct ReservedNonceEpoch(Option<[u8; 8]>);
impl NonceEpochSource for ReservedNonceEpoch {
    type Error = core::convert::Infallible;

    fn reserve_epoch(&mut self) -> Result<Option<[u8; 8]>, Self::Error> {
        Ok(self.0.take())
    }
}

/// One SQLite database shared by all local senders that can use the same AES key.
/// Use an application-controlled local filesystem with reliable SQLite locking
/// and sync semantics. Never replace, restore, clone or reinitialize the file
/// under a still-active key. This backend does not provide rollback protection
/// against filesystem snapshots or allocate across independent databases.
pub struct SqliteNonceEpochs {
    connection: Connection,
    observed: u64,
    maximum_epoch: u64,
}

/// Independent, rollback-resistant high-water mark for one AES key namespace.
pub trait NonceEpochCheckpoint {
    /// Original checkpoint failure.
    type Error;

    /// Atomically advance to `candidate` only if it exceeds the current watermark.
    /// Return true only after durable commit and false if it was not greater.
    /// All senders using the key must share this checkpoint. An implementation
    /// must preserve its watermark across crashes, including ambiguous failures.
    ///
    /// # Errors
    /// The checkpoint could not confirm a durable advance.
    fn advance(&mut self, candidate: u64) -> Result<bool, Self::Error>;
}

/// A durable counter outside both local databases' restore domain, scoped to one
/// AES key namespace. All publishers of the key must use the same counter.
pub trait ExternalNonceCounter: NonceEpochCheckpoint {
    /// Read the confirmed watermark. A concurrent advance after this read must
    /// still be detected by the atomic compare-and-advance operation.
    ///
    /// # Errors
    /// The authority could not confirm its current watermark.
    fn watermark(&mut self) -> Result<u64, Self::Error>;
}

/// A host-local checkpoint in a separate SQLite database.
/// Place it outside the allocator database's backup and restore domain.
/// Restoring both databases together can reuse prefixes. A checkpoint database
/// must be shared by every process using this AES key namespace.
pub struct SqliteNonceCheckpoint(Connection);

impl SqliteNonceCheckpoint {
    /// Create a checkpoint for a fresh namespace. Refuses existing paths.
    ///
    /// # Errors
    /// File, SQLite or durability configuration failure.
    pub fn provision(path: &Path) -> Result<Self, EpochStoreError> {
        let mut connection = SqliteNonceEpochs::create(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE nonce_checkpoint (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last BLOB NOT NULL CHECK (typeof(last) = 'blob' AND length(last) = 8)
        ); INSERT INTO nonce_checkpoint VALUES (1, X'0000000000000000');",
        )?;
        tx.commit()?;
        Ok(Self(connection))
    }

    /// Open an existing checkpoint without creating or repairing it.
    ///
    /// # Errors
    /// File, SQLite, incompatible schema or durability configuration failure.
    pub fn open(path: &Path) -> Result<Self, EpochStoreError> {
        let connection = SqliteNonceEpochs::connect(path)?;
        Self::read(&connection)?;
        Ok(Self(connection))
    }

    fn read(connection: &Connection) -> Result<u64, EpochStoreError> {
        let last = connection.query_row(
            "SELECT last FROM nonce_checkpoint WHERE id = 1",
            [],
            |row| row.get::<_, [u8; 8]>(0),
        )?;
        Ok(u64::from_be_bytes(last))
    }
}

impl NonceEpochCheckpoint for SqliteNonceCheckpoint {
    type Error = EpochStoreError;

    fn advance(&mut self, candidate: u64) -> Result<bool, Self::Error> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        SqliteNonceEpochs::require_delete_journal(&tx)?;
        if candidate <= Self::read(&tx)? {
            return Ok(false);
        }
        if tx.execute(
            "UPDATE nonce_checkpoint SET last = ?1 WHERE id = 1",
            [candidate.to_be_bytes().as_slice()],
        )? != 1
        {
            return Err(EpochStoreError::InvalidState);
        }
        tx.commit()?;
        Ok(true)
    }
}

/// A SQLite allocator whose tokens require confirmation by an independent checkpoint.
pub struct CheckpointedSqliteNonceEpochs<C> {
    store: SqliteNonceEpochs,
    checkpoint: C,
}

/// Failure before issuing a checkpointed nonce token.
pub enum CheckpointedEpochError<E> {
    /// SQLite refused the reservation or the independent checkpoint rejected its counter.
    Store(EpochStoreError),
    /// The independent checkpoint failed after SQLite committed the reservation.
    Checkpoint(E),
}
impl<E> core::fmt::Debug for CheckpointedEpochError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(error) => f.debug_tuple("Store").field(error).finish(),
            Self::Checkpoint(_) => f.write_str("Checkpoint([REDACTED])"),
        }
    }
}
impl<E> core::fmt::Display for CheckpointedEpochError<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Checkpoint(_) => {
                f.write_str("Nonce epoch checkpoint did not confirm the reservation")
            }
        }
    }
}
impl<E: core::error::Error + 'static> core::error::Error for CheckpointedEpochError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Checkpoint(error) => Some(error),
        }
    }
}

impl<C: NonceEpochCheckpoint> CheckpointedSqliteNonceEpochs<C> {
    /// Commit the SQLite reservation, then require a durable external advance.
    /// Call outside the protocol turn. SQLite contention returns `None` without
    /// contacting the checkpoint. A failed or rejected advance burns the SQLite allocation.
    ///
    /// # Errors
    /// SQLite, stale counter, exhaustion or independent checkpoint failure.
    pub fn reserve(
        &mut self,
    ) -> Result<Option<ReservedNonceEpoch>, CheckpointedEpochError<C::Error>> {
        self.recover_and_reserve_above(0)
    }

    /// Recover using a counter floor read from the independent checkpoint for this key.
    /// The next SQLite reservation is strictly above both the floor and the allocator's
    /// stored counter. The checkpoint still must durably confirm that reservation
    /// before a token is returned, including when the supplied floor is stale.
    /// SQLite contention returns `None` without contacting the checkpoint.
    ///
    /// # Errors
    /// SQLite failure, exhaustion, or a checkpoint refusal or failure after reservation.
    pub fn recover_and_reserve_above(
        &mut self,
        checkpoint_floor: u64,
    ) -> Result<Option<ReservedNonceEpoch>, CheckpointedEpochError<C::Error>> {
        let token = self
            .store
            .reserve_above(checkpoint_floor)
            .map_err(CheckpointedEpochError::Store)?;
        if token.is_some()
            && !self
                .checkpoint
                .advance(self.store.observed_counter())
                .map_err(CheckpointedEpochError::Checkpoint)?
        {
            return Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack));
        }
        Ok(token)
    }
}

impl CheckpointedSqliteNonceEpochs<SqliteNonceCheckpoint> {
    /// Require an external durable counter for every reservation through the
    /// resulting handle. Bind it before the first use of the AES key.
    pub fn with_external_counter<C: ExternalNonceCounter>(
        self,
        counter: C,
    ) -> ExternallyGuardedNonceEpochs<C> {
        ExternallyGuardedNonceEpochs {
            local: self,
            counter,
        }
    }

    /// Recover an older allocator using its separately preserved checkpoint.
    /// Burn the skipped interval in one SQLite transaction, then independently
    /// commit the new prefix before returning a token. A concurrent checkpoint
    /// advance can still refuse the candidate; this method does not retry.
    ///
    /// # Errors
    /// Either database refused, the namespace is exhausted, or the checkpoint
    /// rejected the newly committed candidate.
    pub fn recover_and_reserve(
        &mut self,
    ) -> Result<Option<ReservedNonceEpoch>, CheckpointedEpochError<EpochStoreError>> {
        let floor = SqliteNonceCheckpoint::read(&self.checkpoint.0)
            .map_err(CheckpointedEpochError::Checkpoint)?;
        self.recover_and_reserve_above(floor)
    }
}

/// Local allocator and checkpoint guarded against a simultaneous local restore.
pub struct ExternallyGuardedNonceEpochs<C> {
    local: CheckpointedSqliteNonceEpochs<SqliteNonceCheckpoint>,
    counter: C,
}

impl<C: ExternalNonceCounter> ExternallyGuardedNonceEpochs<C> {
    /// Reserve above all three watermarks. A token is issued only after all
    /// three commits. Retry the whole operation after resolving an ambiguous
    /// external failure; never reuse the rejected candidate.
    ///
    /// # Errors
    /// A local database failed, the counter was unavailable or rejected the
    /// advance, or the namespace was exhausted. Local allocator contention
    /// returns `Ok(None)`.
    pub fn reserve(
        &mut self,
    ) -> Result<Option<ReservedNonceEpoch>, CheckpointedEpochError<C::Error>> {
        let external = self
            .counter
            .watermark()
            .map_err(CheckpointedEpochError::Checkpoint)?;
        let local = SqliteNonceCheckpoint::read(&self.local.checkpoint.0)
            .map_err(CheckpointedEpochError::Store)?;
        let token = self
            .local
            .recover_and_reserve_above(local.max(external))
            .map_err(|err| match err {
                CheckpointedEpochError::Store(e) | CheckpointedEpochError::Checkpoint(e) => {
                    CheckpointedEpochError::Store(e)
                }
            })?;
        if token.is_some()
            && !self
                .counter
                .advance(self.local.store.observed_counter())
                .map_err(CheckpointedEpochError::Checkpoint)?
        {
            return Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack));
        }
        Ok(token)
    }
}

const READ: &str = "SELECT last FROM nonce_epoch WHERE id = 1";

impl SqliteNonceEpochs {
    /// Require independent checkpoint confirmation for subsequent reservations
    /// through this handle. All other handles sharing the key must use the same checkpoint.
    pub fn with_checkpoint<C: NonceEpochCheckpoint>(
        self,
        checkpoint: C,
    ) -> CheckpointedSqliteNonceEpochs<C> {
        CheckpointedSqliteNonceEpochs {
            store: self,
            checkpoint,
        }
    }

    /// Create a new namespace for a fresh key. An existing path is refused.
    /// An interrupted provisioning can leave an unusable file that must be
    /// investigated. Never provision a replacement under an already used key.
    ///
    /// # Errors
    /// Path, database initialization or durability configuration failure.
    pub fn provision(path: &Path) -> Result<Self, EpochStoreError> {
        let mut connection = Self::create(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE nonce_epoch (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last BLOB NOT NULL CHECK (typeof(last) = 'blob' AND length(last) = 8)
        ); INSERT INTO nonce_epoch VALUES (1, X'0000000000000000');",
        )?;
        tx.commit()?;
        Ok(Self {
            connection,
            observed: 0,
            maximum_epoch: u64::MAX,
        })
    }

    /// Open an existing namespace. Never creates or repairs missing state.
    ///
    /// # Errors
    /// Missing file, incompatible state or durability configuration failure.
    pub fn open(path: &Path) -> Result<Self, EpochStoreError> {
        Self::open_at_least(path, 0)
    }

    /// Require a committed counter at least as high as a trusted external checkpoint.
    /// The checkpoint must come from outside this database and refer to the same key
    /// namespace. A checkpoint older than the latest reservation cannot detect a
    /// rollback that remains at or above it.
    ///
    /// # Errors
    /// The same errors as [Self::open], or a database below the checkpoint.
    pub fn open_at_least(path: &Path, minimum_committed: u64) -> Result<Self, EpochStoreError> {
        let connection = Self::connect(path)?;
        let observed = Self::read(&connection)?;
        if observed < minimum_committed {
            return Err(EpochStoreError::RolledBack);
        }
        Ok(Self {
            connection,
            observed,
            maximum_epoch: u64::MAX,
        })
    }

    /// Restrict this handle to prefixes at or below an inclusive deployment limit.
    /// Zero disables issuance. Apply the policy to every writer, including reopened
    /// handles. Previously reserved epochs remain usable. Repeated calls can only
    /// tighten this handle's bound. The default is the full eight-octet range.
    #[must_use]
    pub fn with_epoch_limit(mut self, maximum: u64) -> Self {
        self.maximum_epoch = self.maximum_epoch.min(maximum);
        self
    }

    /// Last committed counter observed by this connection. Other writers may have
    /// advanced the database since this observation.
    #[must_use]
    pub const fn observed_counter(&self) -> u64 {
        self.observed
    }

    pub(crate) fn create(path: &Path) -> Result<Connection, EpochStoreError> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| EpochStoreError::File(error.kind()))?;
        Self::connect(path)
    }

    pub(crate) fn connect(path: &Path) -> Result<Connection, EpochStoreError> {
        let connection = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::ZERO)?;
        connection.pragma_update(None, "foreign_keys", true)?;
        Self::require_delete_journal(&connection)?;
        connection.pragma_update(None, "synchronous", "EXTRA")?;
        let sync: u32 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
        if sync != 3 {
            return Err(EpochStoreError::InvalidState);
        }
        Ok(connection)
    }

    fn require_delete_journal(connection: &Connection) -> Result<(), EpochStoreError> {
        let mode: std::string::String =
            connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if mode != "delete" {
            return Err(EpochStoreError::InvalidState);
        }
        Ok(())
    }

    fn read(connection: &Connection) -> Result<u64, EpochStoreError> {
        let last = connection.query_row(READ, [], |row| row.get::<_, [u8; 8]>(0))?;
        Ok(u64::from_be_bytes(last))
    }

    /// Reserve and commit before creating or rekeying a sender.
    /// Returns `None` on SQLite lock contention. Filesystem synchronization can
    /// block, so call this outside a nonblocking protocol turn.
    ///
    /// # Errors
    /// Store failure or exhausted namespace. No token is returned on failure.
    pub fn reserve(&mut self) -> Result<Option<ReservedNonceEpoch>, EpochStoreError> {
        self.reserve_above(0)
    }

    fn reserve_above(
        &mut self,
        checkpoint_floor: u64,
    ) -> Result<Option<ReservedNonceEpoch>, EpochStoreError> {
        match self.commit_next(checkpoint_floor) {
            Ok(token) => Ok(Some(token)),
            Err(error) if error.is_contention() => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn commit_next(
        &mut self,
        checkpoint_floor: u64,
    ) -> Result<ReservedNonceEpoch, EpochStoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_delete_journal(&tx)?;
        let last = Self::read(&tx)?;
        if last < self.observed {
            return Err(EpochStoreError::RolledBack);
        }
        self.observed = last;
        let next = last
            .max(checkpoint_floor)
            .checked_add(1)
            .filter(|next| *next <= self.maximum_epoch)
            .ok_or(EpochStoreError::Exhausted)?;
        let prefix = next.to_be_bytes();
        if tx.execute(
            "UPDATE nonce_epoch SET last = ?1 WHERE id = 1",
            [prefix.as_slice()],
        )? != 1
        {
            return Err(EpochStoreError::InvalidState);
        }
        tx.commit()?;
        self.observed = next;
        Ok(ReservedNonceEpoch(Some(prefix)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;
    use std::{env, fs, path::PathBuf, process::Command};

    pub(super) struct Directory(pub(super) PathBuf);
    impl Directory {
        pub(super) fn new(name: &str) -> Self {
            let path =
                env::temp_dir().join(std::format!("openiec-epochs-{}-{name}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("epochs.sqlite"));
            let _ = fs::remove_file(self.0.join("backup.sqlite"));
            let _ = fs::remove_file(self.0.join("checkpoint.sqlite"));
            let _ = fs::remove_file(self.0.join("checkpoint.sqlite-journal"));
            let _ = fs::remove_dir(&self.0);
        }
    }

    fn replay_receiver() -> crate::SessionReceiver {
        use crate::{
            Protection, ReplayScope, SessionKind, SessionReceiver, SessionWireProfile, Unprotected,
        };

        SessionReceiver::new(
            SessionKind::Goose,
            ReplayScope {
                source: 1,
                key_id: 7,
                generation: 3,
            },
            Unprotected { key_id: 7 }.profile(),
            SessionWireProfile::PINNED_RECEIVER,
            crate::SessionLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn replay_checkpoint_refuses_stale_writers_and_restored_backups() {
        let directory = Directory::new("replay-floor");
        let path = directory.0.join("checkpoint.sqlite");
        let backup = directory.0.join("backup.sqlite");
        let mut receiver = replay_receiver();
        let empty = receiver.replay_snapshot();
        let mut store = SqliteReplayCheckpoint::provision(&path, empty).unwrap();
        let mut other = SqliteReplayCheckpoint::open_at_least(&path, empty).unwrap();
        let mut first = empty;
        first.replay.highest = Some(70);
        first.replay.seen = 1;
        assert!(store.advance(empty, first).unwrap());
        assert!(!other.advance(empty, first).unwrap());
        assert!(!store.advance(first, first).unwrap());
        drop(store);
        drop(other);
        fs::copy(&path, &backup).unwrap();

        let mut newer = first;
        newer.replay.seen |= 1 << 63;
        let mut store = SqliteReplayCheckpoint::open_at_least(&path, first).unwrap();
        assert!(store.advance(first, newer).unwrap());
        assert!(matches!(
            store.advance(newer, first),
            Err(EpochStoreError::RolledBack)
        ));
        drop(store);
        let stored = SqliteReplayCheckpoint::open_at_least(&path, newer)
            .unwrap()
            .checkpoint()
            .unwrap();
        receiver.restore_replay_at_least(stored, newer).unwrap();
        assert_eq!(receiver.replay_snapshot(), newer);
        assert!(matches!(
            SqliteReplayCheckpoint::open_at_least(&backup, newer),
            Err(EpochStoreError::RolledBack)
        ));
        let mut foreign = newer;
        foreign.replay.scope.generation += 1;
        assert!(matches!(
            SqliteReplayCheckpoint::open_at_least(&path, foreign),
            Err(EpochStoreError::InvalidState)
        ));
        let mut observer = SqliteReplayCheckpoint::open_at_least(&path, first).unwrap();
        let writer = SqliteNonceEpochs::connect(&path).unwrap();
        writer
            .execute(
                "UPDATE replay_checkpoint SET seen = X'0000000000000001'",
                [],
            )
            .unwrap();
        assert!(matches!(
            observer.checkpoint(),
            Err(EpochStoreError::RolledBack)
        ));
        assert!(matches!(
            observer.advance(first, newer),
            Err(EpochStoreError::RolledBack)
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "One receive follows storage contention, rollback, retry and stale admission"
    )]
    fn replay_receive_commits_only_after_sqlite_accepts_the_prepared_packet() {
        use crate::{
            Payload, SessionHeader, SessionMessage, Unprotected, encode_into_with_profile,
        };

        let directory = Directory::new("replay-admission");
        let path = directory.0.join("checkpoint.sqlite");
        let mut receiver = replay_receiver();
        let mut stale_receiver = replay_receiver();
        let empty = receiver.replay_snapshot();
        let scope = empty.replay.scope;
        let key = Unprotected {
            key_id: scope.key_id,
        };
        let mut packet = [0; 128];
        let length = encode_into_with_profile(
            SessionMessage {
                header: SessionHeader {
                    kind: empty.kind,
                    sequence: 9,
                    key_id: scope.key_id,
                    time_of_next_key: 0,
                    time_to_next_key: 0,
                },
                payloads: &[Payload {
                    kind: empty.kind,
                    simulation: false,
                    app_id: 1,
                    apdu: &[0x61, 1, 0],
                }],
                nonce: None,
            },
            &key,
            empty.wire,
            crate::SessionLimits::default(),
            &mut [0; 128],
            &mut packet,
        )
        .unwrap();
        let packet = &packet[..length];
        let mut store = SqliteReplayCheckpoint::provision(&path, empty).unwrap();
        let mut other_store = SqliteReplayCheckpoint::open_at_least(&path, empty).unwrap();
        let mut locker = SqliteNonceEpochs::connect(&path).unwrap();
        locker
            .execute_batch(
                "CREATE TABLE admitted_sequences (sequence INTEGER PRIMARY KEY);
                 CREATE TABLE application_samples (
                     sequence INTEGER PRIMARY KEY REFERENCES admitted_sequences(sequence)
                     DEFERRABLE INITIALLY DEFERRED
                 );",
            )
            .unwrap();
        let lock = locker
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let mut workspace = [0; 128];
        let prepared = receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        let error = store
            .commit_receive_with(prepared, |_, _| {
                panic!("writer lock must precede application work")
            })
            .unwrap_err();
        assert!(error.is_contention());
        assert!(!EpochStoreError::Database(Some(ErrorCode::ConstraintViolation)).is_contention());
        assert_eq!(receiver.replay_snapshot(), empty);
        lock.rollback().unwrap();

        let sample_count = || {
            locker
                .query_row("SELECT count(*) FROM application_samples", [], |row| {
                    row.get::<_, u32>(0)
                })
                .unwrap()
        };
        let insert_sample = |tx: &rusqlite::Transaction<'_>,
                             session: &crate::DecodedSession<'_>| {
            tx.execute(
                "INSERT INTO application_samples VALUES (?1)",
                [session.header.sequence],
            )?;
            Ok(true)
        };
        let prepared = receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        assert!(
            store
                .commit_receive_with(prepared, |tx, session| {
                    insert_sample(tx, session)?;
                    Ok(false)
                })
                .unwrap()
                .is_none()
        );
        assert_eq!(sample_count(), 0);
        assert_eq!(store.checkpoint().unwrap(), empty);
        assert_eq!(receiver.replay_snapshot(), empty);

        let prepared = receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        assert!(matches!(
            store.commit_receive_with(prepared, |tx, session| {
                insert_sample(tx, session)?;
                insert_sample(tx, session)
            }),
            Err(EpochStoreError::Database(Some(
                ErrorCode::ConstraintViolation
            )))
        ));
        assert_eq!(sample_count(), 0);
        assert_eq!(store.checkpoint().unwrap(), empty);
        assert_eq!(receiver.replay_snapshot(), empty);

        let prepared = receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        let mut application_succeeded = false;
        assert!(matches!(
            store.commit_receive_with(prepared, |tx, session| {
                insert_sample(tx, session)?;
                application_succeeded = true;
                Ok(true)
            }),
            Err(EpochStoreError::Database(Some(
                ErrorCode::ConstraintViolation
            )))
        ));
        assert!(application_succeeded);
        assert_eq!(sample_count(), 0);
        assert_eq!(store.checkpoint().unwrap(), empty);
        assert_eq!(receiver.replay_snapshot(), empty);
        locker
            .execute("INSERT INTO admitted_sequences VALUES (9)", [])
            .unwrap();

        let mut reader = SqliteNonceEpochs::connect(&path).unwrap();
        let read_tx = reader
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .unwrap();
        assert_eq!(
            read_tx
                .query_row("SELECT count(*) FROM application_samples", [], |row| row
                    .get::<_, u32>(0))
                .unwrap(),
            0
        );
        let prepared = receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        let mut callback_ran = false;
        assert!(matches!(
            store.commit_receive_with(prepared, |tx, session| {
                insert_sample(tx, session)?;
                callback_ran = true;
                Ok(true)
            }),
            Err(EpochStoreError::Database(Some(ErrorCode::DatabaseBusy)))
        ));
        assert!(callback_ran);
        read_tx.rollback().unwrap();
        assert_eq!(sample_count(), 0);
        assert_eq!(store.checkpoint().unwrap(), empty);
        assert_eq!(receiver.replay_snapshot(), empty);

        let prepared = receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        let candidate = prepared.replay_snapshot();
        assert_eq!(
            store
                .commit_receive_with(prepared, insert_sample)
                .unwrap()
                .unwrap()
                .header
                .sequence,
            9
        );
        assert_eq!(receiver.replay_snapshot(), candidate);
        assert_eq!(sample_count(), 1);
        let prepared = stale_receiver
            .prepare(scope, packet, &key, &mut workspace)
            .unwrap();
        assert!(
            other_store
                .commit_receive_with(prepared, |_, _| panic!(
                    "stale receiver reached application"
                ))
                .unwrap()
                .is_none()
        );
        assert_eq!(stale_receiver.replay_snapshot(), empty);
        stale_receiver
            .restore_replay_at_least(other_store.checkpoint().unwrap(), candidate)
            .unwrap();
        assert!(matches!(
            stale_receiver.prepare(scope, packet, &key, &mut workspace),
            Err(crate::SessionError::Replay)
        ));
    }

    #[test]
    #[allow(
        clippy::too_many_lines,
        reason = "Follow one receiver through durable rekey and recovery"
    )]
    fn replay_rekey_persists_new_generation_before_replacing_receiver() {
        let directory = Directory::new("replay-rekey");
        let path = directory.0.join("checkpoint.sqlite");
        let mut receiver = replay_receiver();
        let empty = receiver.replay_snapshot();
        let mut original = empty;
        original.replay.highest = Some(70);
        original.replay.seen = 0b101;
        receiver.restore_replay(original).unwrap();
        let mut store = SqliteReplayCheckpoint::provision(&path, original).unwrap();
        let mut competing_store = SqliteReplayCheckpoint::open_at_least(&path, original).unwrap();
        let mut competing_receiver = replay_receiver();
        competing_receiver.restore_replay(original).unwrap();
        let next = crate::ReplayScope {
            key_id: 8,
            generation: original.replay.scope.generation + 1,
            ..original.replay.scope
        };

        let mut stale = replay_receiver();
        assert!(
            !store
                .rekey_receiver(&mut stale, next, empty.security)
                .unwrap()
        );
        assert_eq!(stale.replay_snapshot(), empty);
        assert!(matches!(
            store.rekey_receiver(&mut receiver, original.replay.scope, original.security),
            Err(EpochStoreError::InvalidState)
        ));
        let mut locker = SqliteNonceEpochs::connect(&path).unwrap();
        let lock = locker
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(matches!(
            store.rekey_receiver(&mut receiver, next, original.security),
            Err(EpochStoreError::Database(Some(ErrorCode::DatabaseBusy)))
        ));
        assert_eq!(receiver.replay_snapshot(), original);
        lock.rollback().unwrap();
        assert_eq!(store.checkpoint().unwrap(), original);

        locker.execute_batch(
            "CREATE TABLE test_key_generation (id INTEGER PRIMARY KEY, generation INTEGER NOT NULL);
             INSERT INTO test_key_generation VALUES (1, 0);"
        ).unwrap();
        let read_lock = locker
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .unwrap();
        let generation = |connection: &Connection| {
            connection
                .query_row(
                    "SELECT generation FROM test_key_generation WHERE id = 1",
                    [],
                    |row| row.get::<_, u32>(0),
                )
                .unwrap()
        };
        assert_eq!(generation(&read_lock), 0);
        let update = |tx: &rusqlite::Transaction<'_>, _: crate::SessionReplaySnapshot| {
            tx.execute(
                "UPDATE test_key_generation SET generation = 1 WHERE id = 1",
                [],
            )?;
            Ok(true)
        };
        let mut invoked = false;
        let error = store
            .rekey_receiver_with(&mut receiver, next, original.security, |tx, candidate| {
                assert_eq!(candidate.replay.scope, next);
                invoked = true;
                update(tx, candidate)
            })
            .unwrap_err();
        assert!(invoked && error.is_contention());
        assert_eq!(receiver.replay_snapshot(), original);
        read_lock.rollback().unwrap();
        assert_eq!(generation(&locker), 0);
        assert_eq!(store.checkpoint().unwrap(), original);

        assert!(
            store
                .rekey_receiver_with(&mut receiver, next, original.security, update)
                .unwrap()
        );
        assert_eq!(generation(&locker), 1);
        let replacement = receiver.replay_snapshot();
        assert_eq!(replacement.replay.scope, next);
        assert_eq!(replacement.replay.highest, None);
        assert_eq!(replacement.replay.seen, 0);
        assert_eq!(store.checkpoint().unwrap(), replacement);
        assert!(matches!(
            competing_store.rekey_receiver_with(
                &mut competing_receiver,
                next,
                original.security,
                |_, _| panic!("obsolete generation reached application work"),
            ),
            Err(EpochStoreError::InvalidState)
        ));
        assert_eq!(competing_receiver.replay_snapshot(), original);
        assert!(matches!(
            competing_store.checkpoint(),
            Err(EpochStoreError::InvalidState)
        ));
        assert_eq!(store.checkpoint().unwrap(), replacement);
        assert_eq!(generation(&locker), 1);
        drop(store);
        assert!(matches!(
            SqliteReplayCheckpoint::open_at_least(&path, original),
            Err(EpochStoreError::InvalidState)
        ));
        assert_eq!(
            SqliteReplayCheckpoint::open_at_least(&path, replacement)
                .unwrap()
                .checkpoint()
                .unwrap(),
            replacement
        );
    }

    #[test]
    #[cfg(feature = "rustcrypto")]
    #[allow(
        clippy::too_many_lines,
        reason = "One test follows key metadata and protected packets across rollback and reopen"
    )]
    fn replay_rekey_reopens_with_new_key_reference_and_rejects_old_ciphertext() {
        use crate::{
            Encryption, Payload, ReplayScope, SecurityProfile, SessionError, SessionHeader,
            SessionKind, SessionLimits, SessionMessage, SessionReceiver, SessionWireProfile,
            Signature, encode_into_with_profile, rustcrypto::RustCryptoKey,
        };

        let directory = Directory::new("replay-key-reference");
        let path = directory.0.join("checkpoint.sqlite");
        let profile = SecurityProfile {
            encryption: Encryption::Aes128Gcm,
            signature: Signature::None,
        };
        let old_key = RustCryptoKey::new(7, profile, &[1; 16]).unwrap();
        let new_key = RustCryptoKey::new(7, profile, &[2; 16]).unwrap();
        let old_scope = ReplayScope {
            source: 1,
            key_id: 7,
            generation: 1,
        };
        let new_scope = ReplayScope {
            generation: 2,
            ..old_scope
        };
        let wire = SessionWireProfile::PINNED_RECEIVER;
        let make_receiver = |scope| {
            SessionReceiver::new(
                SessionKind::Goose,
                scope,
                profile,
                wire,
                SessionLimits::default(),
            )
            .unwrap()
        };
        let mut receiver = make_receiver(old_scope);
        let original = receiver.replay_snapshot();
        let mut store = SqliteReplayCheckpoint::provision(&path, original).unwrap();
        let db = SqliteNonceEpochs::connect(&path).unwrap();
        db.execute_batch("CREATE TABLE key_reference (generation INTEGER NOT NULL); INSERT INTO key_reference VALUES (1);").unwrap();
        let key_reference = || {
            db.query_row("SELECT generation FROM key_reference", [], |row| {
                row.get::<_, u64>(0)
            })
            .unwrap()
        };
        let update_key_reference =
            |tx: &rusqlite::Transaction<'_>, candidate: crate::SessionReplaySnapshot| {
                assert_eq!(candidate.replay.scope, new_scope);
                assert_eq!(candidate.replay.highest, None);
                tx.execute(
                    "UPDATE key_reference SET generation = ?1",
                    [candidate.replay.scope.generation],
                )?;
                Ok(true)
            };
        assert!(
            !store
                .rekey_receiver_with(&mut receiver, new_scope, profile, |tx, candidate| {
                    update_key_reference(tx, candidate)?;
                    Ok(false)
                })
                .unwrap()
        );
        assert_eq!(key_reference(), 1);
        assert_eq!(receiver.replay_snapshot(), original);
        assert_eq!(store.checkpoint().unwrap(), original);
        assert!(
            store
                .rekey_receiver_with(&mut receiver, new_scope, profile, update_key_reference)
                .unwrap()
        );
        let floor = receiver.replay_snapshot();
        drop(store);

        assert_eq!(key_reference(), new_scope.generation);
        let mut store = SqliteReplayCheckpoint::open_at_least(&path, floor).unwrap();
        assert!(
            store
                .checkpoint_with::<()>(|_, _| Err(rusqlite::Error::QueryReturnedNoRows))
                .is_err()
        );
        let (checkpoint, generation) = store
            .checkpoint_with(|tx, candidate| {
                assert_eq!(candidate, floor);
                tx.query_row("SELECT generation FROM key_reference", [], |row| {
                    row.get::<_, u64>(0)
                })
            })
            .unwrap();
        assert_eq!(generation, new_scope.generation);
        let mut receiver = make_receiver(new_scope);
        receiver.restore_replay_at_least(checkpoint, floor).unwrap();
        let encode = |key: &RustCryptoKey<'_>, out: &mut [u8]| {
            encode_into_with_profile(
                SessionMessage {
                    header: SessionHeader {
                        kind: SessionKind::Goose,
                        sequence: 0,
                        key_id: 7,
                        time_of_next_key: 0,
                        time_to_next_key: 0,
                    },
                    payloads: &[Payload {
                        kind: SessionKind::Goose,
                        simulation: false,
                        app_id: 1,
                        apdu: &[0x61, 1, 0],
                    }],
                    nonce: Some(&[0; 12]),
                },
                key,
                wire,
                SessionLimits::default(),
                &mut [0; 128],
                out,
            )
            .unwrap()
        };
        let mut packet = [0; 128];
        let mut workspace = [0; 128];
        let length = encode(&old_key, &mut packet);
        assert!(matches!(
            receiver.prepare(new_scope, &packet[..length], &new_key, &mut workspace),
            Err(SessionError::Authentication)
        ));
        assert_eq!(receiver.replay_snapshot(), floor);
        let length = encode(&new_key, &mut packet);
        let prepared = receiver
            .prepare(new_scope, &packet[..length], &new_key, &mut workspace)
            .unwrap();
        assert!(store.commit_receive(prepared).unwrap().is_some());
        assert_eq!(store.checkpoint().unwrap(), receiver.replay_snapshot());
        assert_eq!(receiver.highest(), Some(0));
    }

    #[test]
    fn replay_checkpoint_recovers_after_process_exit() {
        const DATABASE: &str = "OPENIEC61850_REPLAY_RECOVERY_TEST_DB";
        const MODE: &str = "OPENIEC61850_REPLAY_RECOVERY_TEST_MODE";
        let empty = replay_receiver().replay_snapshot();
        let mut committed = empty;
        committed.replay.highest = Some(70);
        committed.replay.seen = (1 << 63) | 1;
        if let Some(path) = env::var_os(DATABASE) {
            let path = Path::new(&path);
            match env::var(MODE).unwrap().as_str() {
                "committed" => {
                    let mut store = SqliteReplayCheckpoint::open_at_least(path, empty).unwrap();
                    assert!(store.advance(empty, committed).unwrap());
                    std::process::exit(76);
                }
                "interrupted" => {
                    let mut db = SqliteNonceEpochs::connect(path).unwrap();
                    let tx = db
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .unwrap();
                    tx.execute(
                        "UPDATE replay_checkpoint SET highest = 71, seen = X'0000000000000003'",
                        [],
                    )
                    .unwrap();
                    tx.cache_flush().unwrap();
                    std::process::exit(77);
                }
                _ => panic!("invalid replay recovery test mode"),
            }
        }
        let directory = Directory::new("replay-process-recovery");
        let path = directory.0.join("checkpoint.sqlite");
        drop(SqliteReplayCheckpoint::provision(&path, empty).unwrap());
        for (mode, code) in [("committed", 76), ("interrupted", 77)] {
            let child = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite_epochs::tests::replay_checkpoint_recovers_after_process_exit",
                ])
                .env(DATABASE, &path)
                .env(MODE, mode)
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(code), "{child:?}");
            if mode == "interrupted" {
                assert!(directory.0.join("checkpoint.sqlite-journal").is_file());
            }
            let store = SqliteReplayCheckpoint::open_at_least(&path, committed).unwrap();
            assert_eq!(store.checkpoint().unwrap(), committed);
        }
    }

    #[test]
    fn replay_rekey_recovers_key_reference_and_window_after_process_exit() {
        const DATABASE: &str = "OPENIEC61850_REPLAY_REKEY_RECOVERY_TEST_DB";
        const MODE: &str = "OPENIEC61850_REPLAY_REKEY_RECOVERY_TEST_MODE";
        let mut receiver = replay_receiver();
        let mut original = receiver.replay_snapshot();
        original.replay.highest = Some(70);
        original.replay.seen = (1 << 63) | 1;
        let next_scope = crate::ReplayScope {
            generation: original.replay.scope.generation + 1,
            ..original.replay.scope
        };
        let mut replacement = replay_receiver();
        replacement.rekey(next_scope, original.security).unwrap();
        let next = replacement.replay_snapshot();

        if let Some(path) = env::var_os(DATABASE) {
            let mode = env::var(MODE).unwrap();
            assert!(matches!(mode.as_str(), "interrupted" | "committed"));
            let mut store =
                SqliteReplayCheckpoint::open_at_least(Path::new(&path), original).unwrap();
            receiver.restore_replay(original).unwrap();
            assert!(
                store
                    .rekey_receiver_with(
                        &mut receiver,
                        next_scope,
                        original.security,
                        |tx, snapshot| {
                            assert_eq!(snapshot, next);
                            assert_eq!(
                                tx.execute("UPDATE key_reference SET reference = 'next'", [])?,
                                1
                            );
                            if mode == "interrupted" {
                                tx.cache_flush()?;
                                std::process::exit(77);
                            }
                            Ok(true)
                        }
                    )
                    .unwrap()
            );
            std::process::exit(76);
        }

        let directory = Directory::new("replay-rekey-process-recovery");
        let path = directory.0.join("checkpoint.sqlite");
        drop(SqliteReplayCheckpoint::provision(&path, original).unwrap());
        let db = SqliteNonceEpochs::connect(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE key_reference (reference TEXT NOT NULL);
             INSERT INTO key_reference VALUES ('original');",
        )
        .unwrap();
        drop(db);

        for (mode, code, floor, key_reference) in [
            ("interrupted", 77, original, "original"),
            ("committed", 76, next, "next"),
        ] {
            let child = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite_epochs::tests::replay_rekey_recovers_key_reference_and_window_after_process_exit",
                ])
                .env(DATABASE, &path)
                .env(MODE, mode)
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(code), "{child:?}");
            if mode == "interrupted" {
                assert!(directory.0.join("checkpoint.sqlite-journal").is_file());
                assert!(SqliteReplayCheckpoint::open_at_least(&path, next).is_err());
            } else {
                assert!(SqliteReplayCheckpoint::open_at_least(&path, original).is_err());
            }
            let mut store = SqliteReplayCheckpoint::open_at_least(&path, floor).unwrap();
            let (checkpoint, reference) = store
                .checkpoint_with(|tx, _| {
                    tx.query_row("SELECT reference FROM key_reference", [], |row| {
                        row.get::<_, std::string::String>(0)
                    })
                })
                .unwrap();
            assert_eq!(checkpoint, floor);
            assert_eq!(reference, key_reference);
        }
    }

    #[test]
    fn recovery_skips_a_large_stale_range_and_never_wraps() {
        let directory = Directory::new("checkpoint-skip");
        let path = directory.0.join("epochs.sqlite");
        let checkpoint_path = directory.0.join("checkpoint.sqlite");
        let store = SqliteNonceEpochs::provision(&path).unwrap();
        let mut checkpoint = SqliteNonceCheckpoint::provision(&checkpoint_path).unwrap();
        assert!(checkpoint.advance(1_000_000).unwrap());
        let mut guarded = store.with_checkpoint(checkpoint);
        assert_eq!(
            guarded
                .recover_and_reserve()
                .unwrap()
                .unwrap()
                .reserve_epoch()
                .unwrap(),
            Some(1_000_001u64.to_be_bytes())
        );
        assert_eq!(guarded.store.observed_counter(), 1_000_001);
        let mut other = SqliteNonceCheckpoint::open(&checkpoint_path).unwrap();
        assert!(!other.advance(1_000_001).unwrap());
        assert!(other.advance(u64::MAX).unwrap());
        assert!(matches!(
            guarded.recover_and_reserve(),
            Err(CheckpointedEpochError::Store(EpochStoreError::Exhausted))
        ));
        assert_eq!(
            SqliteNonceEpochs::read(&guarded.store.connection).unwrap(),
            1_000_001
        );
    }

    #[test]
    fn separate_checkpoint_survives_exit_and_refuses_restored_allocator() {
        const DB: &str = "OPENIEC61850_SEPARATE_CHECKPOINT_TEST_DB";
        if let Some(path) = env::var_os(DB) {
            let directory = PathBuf::from(path);
            let store = SqliteNonceEpochs::open(&directory.join("epochs.sqlite")).unwrap();
            let checkpoint =
                SqliteNonceCheckpoint::open(&directory.join("checkpoint.sqlite")).unwrap();
            let mut guarded = store.with_checkpoint(checkpoint);
            let mut token = guarded.reserve().unwrap().unwrap();
            assert_eq!(token.reserve_epoch().unwrap(), Some(1u64.to_be_bytes()));
            std::process::exit(76);
        }
        let directory = Directory::new("separate-checkpoint");
        let path = directory.0.join("epochs.sqlite");
        let backup = directory.0.join("backup.sqlite");
        let checkpoint = directory.0.join("checkpoint.sqlite");
        drop(SqliteNonceEpochs::provision(&path).unwrap());
        drop(SqliteNonceCheckpoint::provision(&checkpoint).unwrap());
        assert!(SqliteNonceEpochs::open(&checkpoint).is_err());
        assert!(SqliteNonceCheckpoint::open(&path).is_err());
        fs::copy(&path, &backup).unwrap();
        let child = Command::new(env::current_exe().unwrap())
            .args(["--exact", "sqlite_epochs::tests::separate_checkpoint_survives_exit_and_refuses_restored_allocator"])
            .env(DB, &directory.0).output().unwrap();
        assert_eq!(child.status.code(), Some(76), "{child:?}");
        fs::copy(&backup, &path).unwrap();
        let mut guarded = SqliteNonceEpochs::open(&path)
            .unwrap()
            .with_checkpoint(SqliteNonceCheckpoint::open(&checkpoint).unwrap());
        assert!(matches!(
            guarded.reserve(),
            Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack))
        ));
        assert_eq!(
            guarded.reserve().unwrap().unwrap().reserve_epoch().unwrap(),
            Some(2u64.to_be_bytes())
        );
    }

    #[test]
    fn checkpointed_reservation_recovers_from_process_exit_between_commits() {
        const DB: &str = "OPENIEC61850_NONCE_COMMIT_BOUNDARY_TEST_DB";
        const MODE: &str = "OPENIEC61850_NONCE_COMMIT_BOUNDARY_TEST_MODE";
        struct ExitAtCheckpoint {
            checkpoint: SqliteNonceCheckpoint,
            commit: bool,
        }
        impl NonceEpochCheckpoint for ExitAtCheckpoint {
            type Error = EpochStoreError;

            fn advance(&mut self, candidate: u64) -> Result<bool, Self::Error> {
                assert_eq!(candidate, 1);
                if self.commit {
                    assert!(self.checkpoint.advance(candidate)?);
                }
                std::process::exit(76);
            }
        }
        if let Some(directory) = env::var_os(DB) {
            let directory = PathBuf::from(directory);
            let store = SqliteNonceEpochs::open(&directory.join("epochs.sqlite")).unwrap();
            let checkpoint =
                SqliteNonceCheckpoint::open(&directory.join("checkpoint.sqlite")).unwrap();
            let commit = env::var(MODE).unwrap().parse().unwrap();
            let _ = store
                .with_checkpoint(ExitAtCheckpoint { checkpoint, commit })
                .reserve();
            panic!("checkpoint hook did not terminate the child");
        }

        for commit in [false, true] {
            let directory = Directory::new("nonce-commit-boundary");
            let path = directory.0.join("epochs.sqlite");
            let checkpoint_path = directory.0.join("checkpoint.sqlite");
            drop(SqliteNonceEpochs::provision(&path).unwrap());
            drop(SqliteNonceCheckpoint::provision(&checkpoint_path).unwrap());
            let child = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite_epochs::tests::checkpointed_reservation_recovers_from_process_exit_between_commits",
                ])
                .env(DB, &directory.0)
                .env(MODE, if commit { "true" } else { "false" })
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(76), "{child:?}");
            let store = SqliteNonceEpochs::open(&path).unwrap();
            let checkpoint = SqliteNonceCheckpoint::open(&checkpoint_path).unwrap();
            assert_eq!(store.observed_counter(), 1);
            assert_eq!(
                SqliteNonceCheckpoint::read(&checkpoint.0).unwrap(),
                u64::from(commit)
            );
            let mut guarded = store.with_checkpoint(checkpoint);
            let mut token = guarded.recover_and_reserve().unwrap().unwrap();
            assert_eq!(token.reserve_epoch().unwrap(), Some(2u64.to_be_bytes()));
            assert_eq!(token.reserve_epoch().unwrap(), None);
            assert_eq!(
                SqliteNonceCheckpoint::read(&guarded.checkpoint.0).unwrap(),
                2
            );
        }
    }

    #[test]
    #[cfg(feature = "rustcrypto")]
    fn recovered_checkpointed_tokens_drive_sender_startup_and_rekey() {
        use crate::{
            Encryption, Payload, SecurityProfile, SessionHeader, SessionKind, SessionLimits,
            SessionSender, SessionWireProfile, Signature, rustcrypto::RustCryptoKey,
        };

        let directory = Directory::new("recovered-sender");
        let path = directory.0.join("epochs.sqlite");
        let backup = directory.0.join("backup.sqlite");
        let checkpoint_path = directory.0.join("checkpoint.sqlite");
        drop(SqliteNonceEpochs::provision(&path).unwrap());
        fs::copy(&path, &backup).unwrap();
        let mut checkpoint = SqliteNonceCheckpoint::provision(&checkpoint_path).unwrap();
        assert!(checkpoint.advance(100).unwrap());
        let mut recovered = SqliteNonceEpochs::open(&backup)
            .unwrap()
            .with_checkpoint(checkpoint);
        let key = RustCryptoKey::new(
            7,
            SecurityProfile {
                encryption: Encryption::Aes128Gcm,
                signature: Signature::None,
            },
            &[7; 16],
        )
        .unwrap();
        let header = SessionHeader {
            kind: SessionKind::Goose,
            sequence: 0,
            key_id: 7,
            time_of_next_key: 0,
            time_to_next_key: 0,
        };
        let mut token = recovered.recover_and_reserve().unwrap().unwrap();
        let mut packet = [0; 128];
        let mut sender = SessionSender::with_reserved_epoch(
            header,
            &key,
            SessionWireProfile::DEFAULT,
            &mut packet,
            &mut token,
        )
        .unwrap()
        .unwrap();
        let payload = Payload {
            kind: SessionKind::Goose,
            simulation: false,
            app_id: 1,
            apdu: &[0x61, 1, 0],
        };
        let mut workspace = [0; 128];
        sender
            .prepare(&[payload], &key, SessionLimits::default(), &mut workspace)
            .unwrap();
        assert_eq!(&sender.pending().unwrap()[27..35], &101u64.to_be_bytes());
        sender.discard_pending();
        let mut token = recovered.reserve().unwrap().unwrap();
        assert!(sender.rekey_reserved(header, &key, &mut token).unwrap());
        sender
            .prepare(&[payload], &key, SessionLimits::default(), &mut workspace)
            .unwrap();
        assert_eq!(&sender.pending().unwrap()[27..35], &102u64.to_be_bytes());
        assert_eq!(
            SqliteNonceCheckpoint::read(&recovered.checkpoint.0).unwrap(),
            102
        );
    }

    struct Checkpoint {
        value: Cell<u64>,
        lose_reply: Cell<bool>,
    }
    impl NonceEpochCheckpoint for &Checkpoint {
        type Error = ();

        fn advance(&mut self, candidate: u64) -> Result<bool, Self::Error> {
            if candidate <= self.value.get() {
                return Ok(false);
            }
            self.value.set(candidate);
            if self.lose_reply.replace(false) {
                return Err(());
            }
            Ok(true)
        }
    }

    #[test]
    fn independent_checkpoint_refuses_a_cloned_prefix_and_burns_lost_reply() {
        let directory = Directory::new("checkpoint");
        let path = directory.0.join("epochs.sqlite");
        let backup = directory.0.join("backup.sqlite");
        drop(SqliteNonceEpochs::provision(&path).unwrap());
        fs::copy(&path, &backup).unwrap();
        let checkpoint = Checkpoint {
            value: Cell::new(0),
            lose_reply: Cell::new(false),
        };
        let mut original = SqliteNonceEpochs::open(&path)
            .unwrap()
            .with_checkpoint(&checkpoint);
        let mut restored = SqliteNonceEpochs::open(&backup)
            .unwrap()
            .with_checkpoint(&checkpoint);
        assert_eq!(
            original
                .reserve()
                .unwrap()
                .unwrap()
                .reserve_epoch()
                .unwrap(),
            Some(1u64.to_be_bytes())
        );
        assert!(matches!(
            restored.reserve(),
            Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack))
        ));
        checkpoint.lose_reply.set(true);
        assert!(matches!(
            original.reserve(),
            Err(CheckpointedEpochError::Checkpoint(()))
        ));
        assert_eq!(checkpoint.value.get(), 2);
        assert!(matches!(
            restored.reserve(),
            Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack))
        ));
        assert_eq!(
            original
                .reserve()
                .unwrap()
                .unwrap()
                .reserve_epoch()
                .unwrap(),
            Some(3u64.to_be_bytes())
        );
        assert!(matches!(
            restored.reserve(),
            Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack))
        ));
        checkpoint.value.set(1_000_000);
        assert!(matches!(
            restored.recover_and_reserve_above(999_999),
            Err(CheckpointedEpochError::Store(EpochStoreError::RolledBack))
        ));
        assert_eq!(restored.store.observed_counter(), 1_000_000);
        assert_eq!(
            restored
                .recover_and_reserve_above(checkpoint.value.get())
                .unwrap()
                .unwrap()
                .reserve_epoch()
                .unwrap(),
            Some(1_000_001u64.to_be_bytes())
        );
        assert_eq!(checkpoint.value.get(), 1_000_001);
    }

    #[test]
    fn restored_backup_below_independent_checkpoint_is_refused() {
        let directory = Directory::new("rollback");
        let path = directory.0.join("epochs.sqlite");
        let backup = directory.0.join("backup.sqlite");
        let mut store = SqliteNonceEpochs::provision(&path).unwrap();
        assert!(store.reserve().unwrap().is_some());
        drop(store);
        fs::copy(&path, &backup).unwrap();
        let mut store = SqliteNonceEpochs::open_at_least(&path, 1).unwrap();
        assert!(store.reserve().unwrap().is_some());
        let checkpoint = store.observed_counter();
        assert_eq!(checkpoint, 2);
        drop(store);
        fs::copy(&backup, &path).unwrap();
        assert!(matches!(
            SqliteNonceEpochs::open_at_least(&path, checkpoint),
            Err(EpochStoreError::RolledBack)
        ));
        assert_eq!(
            SqliteNonceEpochs::open(&path).unwrap().observed_counter(),
            1
        );
    }

    #[test]
    fn live_connection_does_not_issue_a_prefix_after_counter_regression() {
        let directory = Directory::new("live-rollback");
        let path = directory.0.join("epochs.sqlite");
        let mut store = SqliteNonceEpochs::provision(&path).unwrap();
        assert!(store.reserve().unwrap().is_some());
        let other = SqliteNonceEpochs::open(&path).unwrap();
        other
            .connection
            .execute("UPDATE nonce_epoch SET last = X'0000000000000000'", [])
            .unwrap();
        assert!(matches!(store.reserve(), Err(EpochStoreError::RolledBack)));
        assert_eq!(store.observed_counter(), 1);
        assert_eq!(SqliteNonceEpochs::read(&other.connection).unwrap(), 0);
    }

    #[test]
    fn competing_writer_cannot_allocate_and_open_never_recreates() {
        let directory = Directory::new("contention");
        let path = directory.0.join("epochs.sqlite");
        assert!(SqliteNonceEpochs::open(&path).is_err());
        assert!(!path.exists());
        let mut first = SqliteNonceEpochs::provision(&path).unwrap();
        assert!(matches!(
            SqliteNonceEpochs::provision(&path),
            Err(EpochStoreError::File(std::io::ErrorKind::AlreadyExists))
        ));
        let mut second = SqliteNonceEpochs::open(&path).unwrap();
        let lock = first
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        assert!(second.reserve().unwrap().is_none());
        lock.rollback().unwrap();
        let mut token = second.reserve().unwrap().unwrap();
        assert_eq!(token.reserve_epoch().unwrap(), Some(1u64.to_be_bytes()));
        assert_eq!(token.reserve_epoch().unwrap(), None);
        assert_eq!(
            first.reserve().unwrap().unwrap().reserve_epoch().unwrap(),
            Some(2u64.to_be_bytes())
        );
        first
            .connection
            .execute("UPDATE nonce_epoch SET last = X'FFFFFFFFFFFFFFFF'", [])
            .unwrap();
        assert!(matches!(second.reserve(), Err(EpochStoreError::Exhausted)));
    }

    #[test]
    fn reader_that_blocks_commit_does_not_publish_an_epoch() {
        let directory = Directory::new("busy-commit");
        let path = directory.0.join("epochs.sqlite");
        let mut reader = SqliteNonceEpochs::provision(&path).unwrap();
        let mut writer = SqliteNonceEpochs::open(&path).unwrap();
        let read_tx = reader.connection.transaction().unwrap();
        assert_eq!(SqliteNonceEpochs::read(&read_tx).unwrap(), 0);
        assert!(writer.reserve().unwrap().is_none());
        read_tx.rollback().unwrap();
        assert_eq!(
            writer.reserve().unwrap().unwrap().reserve_epoch().unwrap(),
            Some(1u64.to_be_bytes())
        );
    }

    #[test]
    fn process_lock_contention_and_interrupted_write_recover() {
        const PATH: &str = "OPENIEC61850_EPOCH_RECOVERY_TEST_DB";
        const MODE: &str = "OPENIEC61850_EPOCH_RECOVERY_TEST_MODE";
        if let Some(path) = env::var_os(PATH) {
            let mut store = SqliteNonceEpochs::open(Path::new(&path)).unwrap();
            match env::var(MODE).unwrap().as_str() {
                "contended" => {
                    assert!(store.reserve().unwrap().is_none());
                    std::process::exit(74);
                }
                "interrupted" => {
                    let tx = store
                        .connection
                        .transaction_with_behavior(TransactionBehavior::Immediate)
                        .unwrap();
                    tx.execute("UPDATE nonce_epoch SET last = X'000000000000002A'", [])
                        .unwrap();
                    tx.cache_flush().unwrap(); // Force the dirty page and rollback journal to disk.
                    std::process::exit(75);
                }
                _ => panic!("invalid epoch recovery test mode"),
            }
        }
        let directory = Directory::new("process-recovery");
        let path = directory.0.join("epochs.sqlite");
        let mut store = SqliteNonceEpochs::provision(&path).unwrap();
        let run = |mode: &str, code| {
            let child = Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite_epochs::tests::process_lock_contention_and_interrupted_write_recover",
                ])
                .env(PATH, &path)
                .env(MODE, mode)
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(code), "{child:?}");
        };
        let lock = store
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        run("contended", 74);
        lock.rollback().unwrap();
        drop(store);
        run("interrupted", 75);
        assert!(directory.0.join("epochs.sqlite-journal").is_file());
        let mut store = SqliteNonceEpochs::open(&path).unwrap();
        assert_eq!(
            store.reserve().unwrap().unwrap().reserve_epoch().unwrap(),
            Some(1u64.to_be_bytes())
        );
    }

    #[test]
    fn committed_but_unreported_epoch_survives_process_exit() {
        const PATH: &str = "OPENIEC61850_EPOCH_CRASH_TEST_DB";
        if let Some(path) = env::var_os(PATH) {
            let mut store = SqliteNonceEpochs::open(Path::new(&path)).unwrap();
            let mut reservation = store.reserve().unwrap().unwrap();
            #[cfg(feature = "rustcrypto")]
            {
                use crate::{
                    Encryption, Payload, SecurityProfile, SessionHeader, SessionKind,
                    SessionLimits, SessionSender, SessionWireProfile, Signature,
                    rustcrypto::RustCryptoKey,
                };
                let key = RustCryptoKey::new(
                    7,
                    SecurityProfile {
                        encryption: Encryption::Aes128Gcm,
                        signature: Signature::None,
                    },
                    &[7; 16],
                )
                .unwrap();
                let mut output = [0; 128];
                let mut work = [0; 128];
                let mut sender = SessionSender::with_reserved_epoch(
                    SessionHeader {
                        kind: SessionKind::Goose,
                        sequence: 0,
                        key_id: 7,
                        time_of_next_key: 0,
                        time_to_next_key: 0,
                    },
                    &key,
                    SessionWireProfile::DEFAULT,
                    &mut output,
                    &mut reservation,
                )
                .unwrap()
                .unwrap();
                sender
                    .prepare(
                        &[Payload {
                            kind: SessionKind::Goose,
                            simulation: false,
                            app_id: 1,
                            apdu: &[0x61, 1, 0],
                        }],
                        &key,
                        SessionLimits::default(),
                        &mut work,
                    )
                    .unwrap();
                assert!(sender.pending().is_some());
                assert_eq!(sender.nonce_prefix(), 1u64.to_be_bytes());
                // Exit with the prepared datagram still owned by the sender.
                std::process::exit(73);
            }
            #[cfg(not(feature = "rustcrypto"))]
            {
                assert_eq!(
                    reservation.reserve_epoch().unwrap(),
                    Some(1u64.to_be_bytes())
                );
                std::process::exit(73);
            }
        }
        let directory = Directory::new("abandoned");
        let path = directory.0.join("epochs.sqlite");
        drop(SqliteNonceEpochs::provision(&path).unwrap());
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlite_epochs::tests::committed_but_unreported_epoch_survives_process_exit",
            ])
            .env(PATH, &path)
            .output()
            .unwrap();
        assert_eq!(child.status.code(), Some(73), "{child:?}");
        let mut store = SqliteNonceEpochs::open(&path).unwrap();
        assert_eq!(
            store.reserve().unwrap().unwrap().reserve_epoch().unwrap(),
            Some(2u64.to_be_bytes())
        );
    }
}

#[cfg(test)]
mod nonce_writers;
