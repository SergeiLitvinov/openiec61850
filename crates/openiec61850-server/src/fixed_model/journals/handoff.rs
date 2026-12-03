//! Single-use handoff for a quiesced mounted journal across hosted process restarts.
use super::{FixedMmsModel, WireJournal};
use openiec61850_mms::journal::JournalVariableEncoding;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Trusted SQLite authority kept outside the journal's backup/restore domain.
/// One writer owns the journal until handoff. Rebuilding the authority from an
/// old copy violates the contract. The database contains no journal payloads.
pub struct JournalHandoffStore {
    db: Connection,
    guarded: bool,
}

fn open_file(path: &Path) -> rusqlite::Result<Connection> {
    if path.as_os_str().is_empty() || path == Path::new(":memory:") {
        return Err(rusqlite::Error::InvalidPath(path.to_owned()));
    }
    let db = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_CREATE,
    )?;
    db.execute_batch("PRAGMA synchronous=FULL;")?;
    Ok(db)
}

fn digest(journal: &WireJournal) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"openiec61850 journal handoff v1\0");
    for text in [&journal.reference, &journal.variable] {
        hash.update((text.len() as u64).to_be_bytes());
        hash.update(text.as_bytes());
    }
    let limits = journal.limits;
    let store = journal.store.limits();
    hash.update([
        u8::from(journal.tagged),
        u8::from(journal.log_control_owned),
        u8::from(journal.store.overflowed()),
        match limits.encoding {
            JournalVariableEncoding::Untagged => 0,
            JournalVariableEncoding::ContextTagged => 1,
        },
    ]);
    for limit in [
        limits.max_entries,
        limits.max_variables,
        limits.max_text,
        limits.max_pdu_size,
        limits.max_entry_id,
        limits.data.max_encoded_size,
        limits.data.max_depth,
        limits.data.max_values,
        limits.data.max_value_octets,
        store.max_entries,
        store.max_entry_octets,
        store.max_total_octets,
        store.max_query_entries,
    ] {
        hash.update((limit as u64).to_be_bytes());
    }
    let (first, next) = journal.store.retained_interval();
    hash.update(first.to_be_bytes());
    hash.update(next.to_be_bytes());
    for entry in journal.store.entries() {
        hash.update(entry.entry_id.to_be_bytes());
        hash.update(entry.timestamp.to_be_bytes());
        hash.update(entry.reason.to_be_bytes());
        hash.update((entry.encoded_data.len() as u64).to_be_bytes());
        hash.update(&entry.encoded_data);
    }
    hash.finalize().into()
}

impl JournalHandoffStore {
    /// Open a dedicated local SQLite file in a trusted directory.
    /// # Errors
    /// Returns storage, schema or configuration errors.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let mut db = open_file(path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name IN
            ('journal_ticket_v2','journal_guard_v2'))",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS journal_handoff_v1 (
                source BLOB NOT NULL, journal TEXT NOT NULL, epoch BLOB NOT NULL,
                digest BLOB NOT NULL, PRIMARY KEY(source,journal)
            ) WITHOUT ROWID;",
        )?;
        tx.commit()?;
        Ok(Self { db, guarded: false })
    }

    /// Provision a new independent guard file once. Keep it outside both local
    /// backup sets. Existing files are never reinitialized.
    /// # Errors
    /// Invalid or occupied path, creation failure or SQLite error.
    pub fn create_guard(path: &Path) -> rusqlite::Result<()> {
        if path == Path::new(":memory:") {
            return Err(rusqlite::Error::InvalidPath(path.into()));
        }
        std::fs::File::create_new(path).map_err(|_| rusqlite::Error::InvalidPath(path.into()))?;
        let db = open_file(path)?;
        db.execute_batch(
            "CREATE TABLE journal_guard_v2 (
            source BLOB NOT NULL, journal TEXT NOT NULL, ticket BLOB NOT NULL,
            epoch BLOB NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(source,journal)
        ) WITHOUT ROWID;",
        )
    }

    /// Open a local ticket database and a separately provisioned guard. Both
    /// must support SQLite rollback journaling and full synchronization.
    /// # Errors
    /// Missing guard, incompatible database roles, unavailable locks or storage.
    pub fn open_guarded(local: &Path, guard: &Path) -> rusqlite::Result<Self> {
        let guard_path = guard
            .canonicalize()
            .map_err(|_| rusqlite::Error::InvalidPath(guard.into()))?;
        let mut db = open_file(local)?;
        let guard_name = guard
            .to_str()
            .ok_or_else(|| rusqlite::Error::InvalidPath(guard.into()))?;
        if local.canonicalize().ok().as_ref() == Some(&guard_path) {
            return Err(rusqlite::Error::InvalidPath(local.into()));
        }
        db.execute("ATTACH DATABASE ?1 AS witness", [guard_name])?;
        db.execute_batch("PRAGMA witness.synchronous=FULL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let roles_match: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM witness.sqlite_schema WHERE name='journal_guard_v2')
             AND NOT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name IN ('journal_guard_v2','journal_handoff_v1'))",
            [], |row| row.get(0))?;
        if !roles_match {
            return Err(rusqlite::Error::InvalidQuery);
        }
        for pragma in ["PRAGMA main.journal_mode", "PRAGMA witness.journal_mode"] {
            if tx.query_row(pragma, [], |row| row.get::<_, String>(0))? != "delete" {
                return Err(rusqlite::Error::InvalidQuery);
            }
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS journal_ticket_v2 (
                source BLOB NOT NULL, journal TEXT NOT NULL, ticket BLOB NOT NULL,
                PRIMARY KEY(source,journal)
            ) WITHOUT ROWID;",
        )?;
        tx.commit()?;
        Ok(Self { db, guarded: true })
    }

    /// After persisting the application journal and stopping service, relinquish
    /// its epoch. A pending handoff is never overwritten. Returns false for a
    /// missing/inactive journal or existing handoff.
    /// # Errors
    /// Storage failure. An ambiguous commit leaves the old source inactive.
    pub fn release(
        &mut self,
        model: &mut FixedMmsModel,
        source: &[u8; 32],
        name: &str,
    ) -> rusqlite::Result<bool> {
        let Some(journal) = model.journals.iter_mut().find(|j| j.reference == name) else {
            return Ok(false);
        };
        let Some(epoch) = journal.epoch else {
            return Ok(false);
        };
        let transaction = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = if self.guarded {
            let mut ticket = [0u8; 32];
            getrandom::getrandom(&mut ticket).map_err(|_| rusqlite::Error::InvalidQuery)?;
            let issued = transaction.execute(
                "INSERT INTO witness.journal_guard_v2 VALUES (?1,?2,?3,?4,?5)
                 ON CONFLICT(source,journal) DO NOTHING",
                params![source, name, ticket, epoch, digest(journal)],
            )?;
            if issued != 0 {
                transaction.execute(
                    "INSERT INTO main.journal_ticket_v2 VALUES (?1,?2,?3)
                    ON CONFLICT(source,journal) DO UPDATE SET ticket=excluded.ticket",
                    params![source, name, ticket],
                )?;
            }
            issued
        } else {
            transaction.execute(
                "INSERT INTO journal_handoff_v1(source,journal,epoch,digest) VALUES (?1,?2,?3,?4)
             ON CONFLICT(source,journal) DO NOTHING",
                params![source, name, epoch, digest(journal)],
            )?
        };
        if inserted == 0 {
            return Ok(false);
        }
        journal.epoch = None;
        transaction.commit()?;
        Ok(true)
    }

    /// Restore the original epoch once, only on an inactive journal with exactly
    /// the saved retained history and configuration. A mismatch preserves the
    /// handoff. Returns None if absent, already active, consumed or mismatched.
    /// # Errors
    /// Storage or malformed epoch. Service stays inactive on commit failure.
    pub fn acquire(
        &mut self,
        model: &mut FixedMmsModel,
        source: &[u8; 32],
        name: &str,
    ) -> rusqlite::Result<Option<[u8; 32]>> {
        let Some(journal) = model.journals.iter_mut().find(|j| j.reference == name) else {
            return Ok(None);
        };
        if journal.epoch.is_some() {
            return Ok(None);
        }
        let hash = digest(journal);
        let transaction = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let epoch = if self.guarded {
            let result = transaction.query_row(
                "DELETE FROM witness.journal_guard_v2 WHERE source=?1 AND journal=?2 AND digest=?3
                 AND ticket=(SELECT ticket FROM main.journal_ticket_v2 WHERE source=?1 AND journal=?2)
                 RETURNING epoch", params![source,name,hash], |row| row.get::<_, [u8;32]>(0)).optional()?;
            if result.is_some() {
                transaction.execute(
                    "DELETE FROM main.journal_ticket_v2 WHERE source=?1 AND journal=?2",
                    params![source, name],
                )?;
            }
            result
        } else {
            transaction.query_row(
            "DELETE FROM journal_handoff_v1 WHERE source=?1 AND journal=?2 AND digest=?3 RETURNING epoch",
            params![source, name, hash], |row| row.get::<_, [u8; 32]>(0),
        ).optional()?
        };
        transaction.commit()?;
        journal.epoch = epoch;
        Ok(epoch)
    }
}
