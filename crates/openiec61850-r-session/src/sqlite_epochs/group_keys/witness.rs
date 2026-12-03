//! Mirror security-relevant state using SQLite's atomic multi-database rollback journal.
use super::{EpochStoreError, GroupKeyStore, SCHEMA, SqliteNonceEpochs};
use rusqlite::{Connection, TransactionBehavior};
use std::path::Path;

fn attach(db: &Connection, witness: &Path) -> Result<(), EpochStoreError> {
    // Resolve an existing file before ATTACH (which otherwise creates missing databases).
    let _validated = SqliteNonceEpochs::connect(witness)?;
    db.execute(
        "ATTACH DATABASE ?1 AS witness",
        [witness.to_str().ok_or(EpochStoreError::InvalidState)?],
    )?;
    db.execute_batch("PRAGMA witness.synchronous=EXTRA")?;
    Ok(())
}

/// Authority metadata retained by an independent trusted vault. Contains no key bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupRecoveryPoint {
    /// Enrolled group identity.
    pub group: [u8; 16],
    /// Current key reference.
    pub key: super::GroupKeyId,
    /// Whether this generation is authorized.
    pub active: bool,
    /// Unspent verification attempts.
    pub remaining: u32,
}

impl GroupRecoveryPoint {
    fn vault_mac(&self, revision: u64, key: &[u8; 32]) -> hmac::Hmac<sha2::Sha256> {
        use hmac::Mac;
        let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).expect("fixed HMAC key");
        mac.update(b"openiec61850:group-recovery:v1");
        mac.update(&self.group);
        mac.update(&revision.to_be_bytes());
        mac.update(&self.key.generation.to_be_bytes());
        mac.update(&self.key.fingerprint);
        mac.update(&[u8::from(self.active)]);
        mac.update(&self.remaining.to_be_bytes());
        mac
    }

    /// Authenticate this checkpoint with a dedicated vault key and unique publication revision.
    #[must_use]
    pub fn vault_tag(&self, revision: u64, key: &[u8; 32]) -> [u8; 32] {
        use hmac::Mac;
        self.vault_mac(revision, key).finalize().into_bytes().into()
    }
}

impl GroupKeyStore {
    /// Capture the guarded state in one read. Quiesce all users before taking
    /// the final recovery point and keep it outside both SQLite restore domains.
    /// # Errors
    /// Missing witness, inconsistent rows or invalid metadata.
    pub fn recovery_point(&self) -> Result<GroupRecoveryPoint, EpochStoreError> {
        Ok(self.0.query_row(
            "SELECT group_id,generation,fingerprint,active,remaining FROM main.group_key
             JOIN witness.anchor USING(generation,fingerprint,active,remaining)
             JOIN main.witness_identity USING(group_id) WHERE id=1",
            [],
            |row| {
                Ok(GroupRecoveryPoint {
                    group: row.get(0)?,
                    key: super::GroupKeyId {
                        generation: row.get(1)?,
                        fingerprint: row.get(2)?,
                    },
                    active: row.get(3)?,
                    remaining: row.get(4)?,
                })
            },
        )?)
    }

    /// Restore both ledgers from the latest authenticated vault point. All
    /// writers must be stopped. An older point cannot recover a later loss of
    /// budget or revocation; its freshness is the vault's responsibility.
    /// # Errors
    /// Wrong group, conflicting state, stale point or database failure.
    pub fn recover_from_vault(
        primary: &Path,
        witness: &Path,
        point: GroupRecoveryPoint,
    ) -> Result<Self, EpochStoreError> {
        Self::recover_locked(primary, witness, || Ok(point))
    }

    /// Admit a vault record against the separately trusted current publication revision.
    /// Load the live head inside the callback, from outside the record restore domain.
    /// Writers to either attached SQLite database are fenced before the callback runs.
    /// Use stable paths; replacing live database files bypasses SQLite locks.
    /// # Errors
    /// Unavailable head, invalid MAC, revision/group mismatch or reconciliation failure.
    pub fn recover_verified(
        primary: &Path,
        witness: &Path,
        group: [u8; 16],
        key: &[u8; 32],
        load: impl FnOnce() -> Result<(u64, GroupRecoveryPoint, [u8; 32]), EpochStoreError>,
    ) -> Result<Self, EpochStoreError> {
        use hmac::Mac;
        Self::recover_locked(primary, witness, || {
            let (live_revision, point, tag) = load()?;
            if point.group != group
                || point
                    .vault_mac(live_revision, key)
                    .verify_slice(&tag)
                    .is_err()
            {
                return Err(EpochStoreError::InvalidState);
            }
            Ok(point)
        })
    }

    /// Verify a restorable vault revision against an independent committed high-water mark.
    /// Use a separate restore domain and counter namespace for each group. Serialize
    /// checkpoint publication with recovery until the SQLite transaction completes.
    /// Revision zero is reserved for an unpublished namespace.
    ///
    /// # Errors
    /// Missing, stale or unconfirmed revision, invalid record or ledger failure.
    pub fn recover_anchored(
        primary: &Path,
        witness: &Path,
        group: [u8; 16],
        key: &[u8; 32],
        watermark: impl FnOnce() -> Result<u64, EpochStoreError>,
        load: impl FnOnce() -> Result<(u64, GroupRecoveryPoint, [u8; 32]), EpochStoreError>,
    ) -> Result<Self, EpochStoreError> {
        Self::recover_verified(primary, witness, group, key, || {
            let record = load()?;
            if record.0 == 0 || watermark()? != record.0 {
                return Err(EpochStoreError::RolledBack);
            }
            Ok(record)
        })
    }

    fn recover_locked(
        primary: &Path,
        witness: &Path,
        load: impl FnOnce() -> Result<GroupRecoveryPoint, EpochStoreError>,
    ) -> Result<Self, EpochStoreError> {
        let mut db = SqliteNonceEpochs::connect(primary)?;
        attach(&db, witness)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let point = load()?;
        for (table, identity) in [
            (
                "main.group_key",
                "id=1 AND (SELECT group_id FROM main.witness_identity)=?1",
            ),
            ("witness.anchor", "group_id=?1"),
        ] {
            let changed = tx.execute(
                &std::format!(
                    "UPDATE {table} SET generation=?2,fingerprint=?3,active=?4,remaining=?5
                 WHERE {identity} AND (generation<?2 OR (generation=?2 AND fingerprint=?3
                 AND active>=?4 AND remaining>=?5))"
                ),
                rusqlite::params![
                    point.group,
                    point.key.generation,
                    point.key.fingerprint,
                    point.active,
                    point.remaining
                ],
            )?;
            if changed != 1 {
                return Err(EpochStoreError::RolledBack);
            }
        }
        tx.commit()?;
        Self::guard_attached(db, point.key.generation)
    }
}

impl GroupKeyStore {
    /// Create a new group and independent witness. Keep the witness outside
    /// the authority's backup domain, on a filesystem supporting SQLite sync/locking.
    /// # Errors
    /// Either path exists, initialization, entropy, or durability failure.
    pub fn provision_guarded(primary: &Path, witness: &Path) -> Result<Self, EpochStoreError> {
        let mut db = SqliteNonceEpochs::create(primary)?;
        drop(SqliteNonceEpochs::create(witness)?);
        attach(&db, witness)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(SCHEMA)?;
        tx.execute_batch(
            "CREATE TABLE witness_identity(group_id BLOB NOT NULL);
            CREATE TABLE witness.anchor(group_id BLOB PRIMARY KEY, generation INTEGER NOT NULL,
                fingerprint BLOB NOT NULL, active INTEGER NOT NULL, remaining INTEGER NOT NULL);",
        )?;
        let mut identity = [0u8; 16];
        getrandom::getrandom(&mut identity).map_err(|_| EpochStoreError::InvalidState)?;
        tx.execute("INSERT INTO witness_identity VALUES(?1)", [identity])?;
        tx.execute("INSERT INTO witness.anchor SELECT ?1,generation,fingerprint,active,remaining FROM main.group_key",[identity])?;
        tx.commit()?;
        Self::guard_attached(db, 0)
    }

    /// Open only if the group identity, key, revocation and global verification
    /// budget agree with the independently retained witness.
    /// # Errors
    /// Foreign/missing witness, restored older state, SQLite or durability failure.
    pub fn open_guarded(
        primary: &Path,
        witness: &Path,
        minimum_generation: u32,
    ) -> Result<Self, EpochStoreError> {
        let db = SqliteNonceEpochs::connect(primary)?;
        attach(&db, witness)?;
        Self::guard_attached(db, minimum_generation)
    }
    /// Reconcile an older primary copy against the enrolled, independently retained
    /// witness. Only the primary is repaired. A newer primary or a conflicting key
    /// at the same generation is refused. Close existing handles before file restore.
    /// # Errors
    /// Foreign identity, stale witness, unavailable storage or reconciliation failure.
    pub fn recover_guarded(
        primary: &Path,
        witness: &Path,
        group: [u8; 16],
        floor: u32,
    ) -> Result<Self, EpochStoreError> {
        let mut db = SqliteNonceEpochs::connect(primary)?;
        attach(&db, witness)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE main.group_key AS k SET (generation,fingerprint,active,remaining)=
             (a.generation,a.fingerprint,a.active,a.remaining)
             FROM witness.anchor a JOIN main.witness_identity i USING(group_id)
             WHERE k.id=1 AND i.group_id=?1 AND a.generation>=?2 AND
             (a.generation>k.generation OR
              (a.generation=k.generation AND a.fingerprint=k.fingerprint
               AND a.active<=k.active AND a.remaining<=k.remaining))",
            rusqlite::params![group, floor],
        )?;
        if changed != 1 {
            return Err(EpochStoreError::RolledBack);
        }
        tx.commit()?;
        Self::guard_attached(db, floor)
    }

    fn guard_attached(
        mut db: Connection,
        minimum_generation: u32,
    ) -> Result<Self, EpochStoreError> {
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.group_key k
            JOIN witness.anchor a USING(generation,fingerprint,active,remaining)
            JOIN main.witness_identity i ON i.group_id=a.group_id WHERE k.id=1 AND k.generation>=?1)",[minimum_generation],|row|row.get(0))?;
        if !matches {
            return Err(EpochStoreError::RolledBack);
        }
        // A TEMP trigger may update the attached witness in the same transaction.
        // Abort the original write if its expected predecessor differs in either file.
        tx.execute_batch(
            "CREATE TEMP TRIGGER mirror_group_key AFTER UPDATE ON main.group_key
            BEGIN
              UPDATE anchor SET generation=NEW.generation,fingerprint=NEW.fingerprint,
                active=NEW.active,remaining=NEW.remaining
                WHERE group_id=(SELECT group_id FROM main.witness_identity)
                AND generation=OLD.generation AND fingerprint=OLD.fingerprint
                AND active=OLD.active AND remaining=OLD.remaining;
              SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'group witness mismatch') END;
            END;",
        )?;
        tx.commit()?;
        Ok(Self(db))
    }
    /// Identifier to pin during enrollment with this guarded authority.
    /// # Errors
    /// The authority has no witness identity or its schema is invalid.
    pub fn group_id(&self) -> Result<[u8; 16], EpochStoreError> {
        Ok(self
            .0
            .query_row("SELECT group_id FROM witness_identity", [], |row| {
                row.get(0)
            })?)
    }
}
