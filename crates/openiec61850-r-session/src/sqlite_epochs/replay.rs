//! Optional host-local store for one explicitly admitted replay policy.
use super::{EpochStoreError, SqliteNonceEpochs};
use crate::{
    DecodedSession, Encryption, Hmac256LengthEncoding, PayloadLengthEncoding,
    PreparedSessionReceive, ReplayScope, ReplayWindow, SecurityProfile, SessionKind,
    SessionReceiver, SessionReplaySnapshot, SessionVersion,
};
use core::cell::Cell;
use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use std::path::Path;

/// A synchronous SQLite replay checkpoint for one admitted receive policy.
/// Keep its database outside the backup domain of the state it protects.
/// A successful update persists the checkpoint before returning. Applications
/// that require atomic checkpoint and application effects need shared storage.
pub struct SqliteReplayCheckpoint {
    connection: Connection,
    observed: Cell<SessionReplaySnapshot>,
}

impl SqliteReplayCheckpoint {
    /// Provision a new database with an explicitly trusted initial checkpoint.
    /// # Errors
    /// Invalid initial bitmap, existing path, or storage/durability failure.
    pub fn provision(path: &Path, initial: SessionReplaySnapshot) -> Result<Self, EpochStoreError> {
        window(initial)?;
        let mut connection = SqliteNonceEpochs::create(path)?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE replay_checkpoint (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                policy BLOB NOT NULL CHECK (typeof(policy) = 'blob' AND length(policy) = 27),
                highest INTEGER,
                seen BLOB NOT NULL CHECK (typeof(seen) = 'blob' AND length(seen) = 8)
            );",
        )?;
        tx.execute(
            "INSERT INTO replay_checkpoint VALUES (1, ?1, ?2, ?3)",
            params![
                policy_bytes(initial),
                initial.replay.highest,
                initial.replay.seen.to_be_bytes()
            ],
        )?;
        tx.commit()?;
        Ok(Self {
            connection,
            observed: Cell::new(initial),
        })
    }

    /// Open existing storage and compare it with an independently trusted floor.
    /// # Errors
    /// Storage failure, mismatched policy, invalid bitmap, or replay rollback.
    pub fn open_at_least(
        path: &Path,
        floor: SessionReplaySnapshot,
    ) -> Result<Self, EpochStoreError> {
        window(floor)?;
        let store = Self {
            connection: SqliteNonceEpochs::connect(path)?,
            observed: Cell::new(floor),
        };
        store.checkpoint()?;
        Ok(store)
    }

    /// Read the latest committed checkpoint for this policy.
    /// # Errors
    /// Storage failure, mismatched policy, invalid bitmap, or rollback below
    /// the most recent checkpoint observed by this handle.
    pub fn checkpoint(&self) -> Result<SessionReplaySnapshot, EpochStoreError> {
        let checkpoint = read(&self.connection, self.observed.get())?;
        self.observed.set(checkpoint);
        Ok(checkpoint)
    }

    /// Read a replay checkpoint and application metadata from the same SQLite snapshot.
    /// Use this during recovery to select the key reference stored by
    /// [Self::rekey_receiver_with]. The callback must only read through the supplied
    /// transaction and leave transaction control to the store. The transaction is
    /// rolled back before returning the results.
    ///
    /// # Errors
    /// Invalid or rolled-back checkpoint, SQLite failure, or an application query error.
    pub fn checkpoint_with<T>(
        &mut self,
        load: impl FnOnce(&Transaction<'_>, SessionReplaySnapshot) -> rusqlite::Result<T>,
    ) -> Result<(SessionReplaySnapshot, T), EpochStoreError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)?;
        let checkpoint = read(&tx, self.observed.get())?;
        self.observed.set(checkpoint);
        let metadata = load(&tx, checkpoint)?;
        tx.rollback()?;
        Ok((checkpoint, metadata))
    }

    /// Persist an empty checkpoint for a newer admitted key generation, then
    /// replace the receiver policy. The receiver must match the stored checkpoint.
    /// Use fresh key material when reusing a key ID. The application is responsible
    /// for durable key provisioning and an independent floor for the new generation.
    /// Returns false if another writer has advanced the original checkpoint.
    /// # Errors
    /// Invalid or mismatched policy, stale generation, rollback or storage failure.
    pub fn rekey_receiver(
        &mut self,
        receiver: &mut SessionReceiver,
        scope: ReplayScope,
        security: SecurityProfile,
    ) -> Result<bool, EpochStoreError> {
        self.rekey_receiver_with(receiver, scope, security, |_, _| Ok(true))
    }

    /// Update application metadata and the new replay generation in one SQLite transaction.
    /// The callback receives the empty checkpoint for the new generation after the original
    /// checkpoint has been checked. Return `Ok(false)` to decline the change. Use the
    /// supplied transaction for writes and leave transaction control and the replay
    /// checkpoint table to the store. Key material remains application-managed.
    /// # Errors
    /// SQLite failure in the callback or store, invalid policy, or rolled-back checkpoint.
    pub fn rekey_receiver_with(
        &mut self,
        receiver: &mut SessionReceiver,
        scope: ReplayScope,
        security: SecurityProfile,
        apply: impl FnOnce(&Transaction<'_>, SessionReplaySnapshot) -> rusqlite::Result<bool>,
    ) -> Result<bool, EpochStoreError> {
        let original = receiver.replay_snapshot();
        if policy_bytes(original) != policy_bytes(self.observed.get()) {
            return Err(EpochStoreError::InvalidState);
        }
        let replacement = receiver
            .rekeyed(scope, security)
            .map_err(|_| EpochStoreError::InvalidState)?;
        let candidate = replacement.replay_snapshot();
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = read(&tx, self.observed.get())?;
        self.observed.set(stored);
        if stored != original {
            return Ok(false);
        }
        if !apply(&tx, candidate)? {
            tx.rollback()?;
            return Ok(false);
        }
        if tx.execute(
            "UPDATE replay_checkpoint SET policy = ?1, highest = NULL, seen = X'0000000000000000' WHERE id = 1",
            [policy_bytes(candidate)],
        )? != 1 {
            return Err(EpochStoreError::InvalidState);
        }
        tx.commit()?;
        *receiver = replacement;
        self.observed.set(candidate);
        Ok(true)
    }

    /// Persist the prepared packet's replay checkpoint before committing the receiver.
    /// Call after application validation. Returns `None` if another writer has advanced
    /// the checkpoint since this receiver's last commit. The receiver is unchanged on
    /// refusal. This synchronous operation commits replay state only.
    /// # Errors
    /// Storage failure, invalid policy or rolled-back checkpoint.
    pub fn commit_receive<'work>(
        &mut self,
        prepared: PreparedSessionReceive<'_, 'work>,
    ) -> Result<Option<DecodedSession<'work>>, EpochStoreError> {
        self.commit_receive_with(prepared, |_, _| Ok(true))
    }

    /// Commit application writes and the prepared replay checkpoint in one transaction.
    /// The callback runs only if the receiver's previous checkpoint still matches storage.
    /// SQLite foreign-key enforcement is enabled for application writes.
    /// Return `Ok(false)` to roll back and leave the packet uncommitted. The callback
    /// must use the supplied transaction for its writes and leave transaction control
    /// and the replay checkpoint table to the store. `None` means refusal or conflict.
    /// # Errors
    /// SQLite failure in the callback or store, invalid policy, or rolled-back checkpoint.
    pub fn commit_receive_with<'work>(
        &mut self,
        prepared: PreparedSessionReceive<'_, 'work>,
        apply: impl FnOnce(&Transaction<'_>, &DecodedSession<'_>) -> rusqlite::Result<bool>,
    ) -> Result<Option<DecodedSession<'work>>, EpochStoreError> {
        if !self.advance_with(
            prepared.previous_replay_snapshot(),
            prepared.replay_snapshot(),
            |tx| apply(tx, prepared.session()),
        )? {
            return Ok(None);
        }
        Ok(Some(prepared.commit()))
    }

    /// Commit a newer checkpoint if storage still contains exactly `expected`.
    /// Returns false for a concurrent update or a no-op. Out-of-order delivery
    /// may advance the bitmap without changing the highest sequence.
    /// # Errors
    /// Storage failure, invalid/mismatched checkpoints or a candidate that loses
    /// committed replay history. SQLite contention is a storage error.
    pub fn advance(
        &mut self,
        expected: SessionReplaySnapshot,
        candidate: SessionReplaySnapshot,
    ) -> Result<bool, EpochStoreError> {
        self.advance_with(expected, candidate, |_| Ok(true))
    }

    fn advance_with(
        &mut self,
        expected: SessionReplaySnapshot,
        candidate: SessionReplaySnapshot,
        apply: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<bool>,
    ) -> Result<bool, EpochStoreError> {
        let policy = policy_bytes(self.observed.get());
        if policy_bytes(expected) != policy || policy_bytes(candidate) != policy {
            return Err(EpochStoreError::InvalidState);
        }
        if !window(candidate)?.covers(&window(expected)?) {
            return Err(EpochStoreError::RolledBack);
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored = read(&tx, self.observed.get())?;
        self.observed.set(stored);
        if stored != expected || candidate == expected {
            return Ok(false);
        }
        if !apply(&tx)? {
            tx.rollback()?;
            return Ok(false);
        }
        if tx.execute(
            "UPDATE replay_checkpoint SET highest = ?1, seen = ?2 WHERE id = 1",
            params![
                candidate.replay.highest,
                candidate.replay.seen.to_be_bytes()
            ],
        )? != 1
        {
            return Err(EpochStoreError::InvalidState);
        }
        tx.commit()?;
        self.observed.set(candidate);
        Ok(true)
    }
}

fn read(
    connection: &Connection,
    policy: SessionReplaySnapshot,
) -> Result<SessionReplaySnapshot, EpochStoreError> {
    let (stored, highest, seen) = connection.query_row(
        "SELECT policy, highest, seen FROM replay_checkpoint WHERE id = 1",
        [],
        |row| {
            Ok((
                row.get::<_, [u8; 27]>(0)?,
                row.get::<_, Option<u32>>(1)?,
                row.get::<_, [u8; 8]>(2)?,
            ))
        },
    )?;
    if stored != policy_bytes(policy) {
        return Err(EpochStoreError::InvalidState);
    }
    let mut snapshot = policy;
    snapshot.replay.highest = highest;
    snapshot.replay.seen = u64::from_be_bytes(seen);
    if !window(snapshot)?.covers(&window(policy)?) {
        return Err(EpochStoreError::RolledBack);
    }
    Ok(snapshot)
}

fn window(snapshot: SessionReplaySnapshot) -> Result<ReplayWindow, EpochStoreError> {
    snapshot
        .version
        .validate_security(snapshot.security)
        .map_err(|_| EpochStoreError::InvalidState)?;
    ReplayWindow::from_snapshot(snapshot.replay.scope, snapshot.replay)
        .map_err(|_| EpochStoreError::InvalidState)
}

fn policy_bytes(snapshot: SessionReplaySnapshot) -> [u8; 27] {
    let scope = snapshot.replay.scope;
    let mut bytes = [0; 27];
    bytes[..7].copy_from_slice(&[
        1, // Storage format version.
        match snapshot.kind {
            SessionKind::Goose => 1,
            SessionKind::SampledValues => 2,
            SessionKind::Management => 3,
            SessionKind::Tunneled => 4,
        },
        match snapshot.version {
            SessionVersion::V1 => 1,
            SessionVersion::V2 => 2,
        },
        match snapshot.security.encryption {
            Encryption::None => 0,
            Encryption::Aes128Gcm => 1,
            Encryption::Aes256Gcm => 2,
        },
        snapshot.security.signature.wire_id(),
        u8::from(snapshot.wire.payload_length == PayloadLengthEncoding::ApduPlusTwo),
        u8::from(snapshot.wire.hmac256_length == Hmac256LengthEncoding::Reported16),
    ]);
    bytes[7..15].copy_from_slice(&scope.source.to_be_bytes());
    bytes[15..19].copy_from_slice(&scope.key_id.to_be_bytes());
    bytes[19..].copy_from_slice(&scope.generation.to_be_bytes());
    bytes
}
