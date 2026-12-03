//! Disk-backed logical file namespace. Only the provisioning path reaches the OS.
use super::{FileBytes, FileFailure, FileMetadata, FilePath, FileStore};
use rusqlite::{
    Connection, Error, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params,
};
use std::{path::Path, time::Duration};

/// Optional persistent store in one application-owned SQLite database.
/// All writers must use this API. The local directory and database are trusted
/// provisioning inputs. The two logical quotas are shared by all connections.
pub struct SqliteFileStore(Connection);

#[allow(clippy::needless_pass_by_value, reason = "Preserve the call signature")]
fn failure(error: Error) -> FileFailure {
    match error.sqlite_error_code() {
        Some(
            ErrorCode::DatabaseBusy
            | ErrorCode::DatabaseLocked
            | ErrorCode::DiskFull
            | ErrorCode::TooBig
            | ErrorCode::OutOfMemory,
        ) => FileFailure::Resource,
        Some(ErrorCode::ReadOnly | ErrorCode::PermissionDenied) => FileFailure::Denied,
        _ => FileFailure::Io,
    }
}

impl SqliteFileStore {
    /// Open or initialize a dedicated database. Reopening requires identical quotas.
    /// # Errors
    /// Invalid quotas, a busy database, or filesystem/database failure.
    pub fn open(
        path: &Path,
        maximum_files: usize,
        maximum_bytes: usize,
    ) -> Result<Self, FileFailure> {
        let limits = (
            i64::try_from(maximum_files).map_err(|_| FileFailure::Resource)?,
            i64::try_from(maximum_bytes).map_err(|_| FileFailure::Resource)?,
        );
        if limits.0 == 0 || limits.1 == 0 {
            return Err(FileFailure::Resource);
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )
        .map_err(failure)?;
        db.busy_timeout(Duration::ZERO).map_err(failure)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failure)?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS file_limits (
            id INTEGER PRIMARY KEY CHECK(id=1), max_files INTEGER NOT NULL, max_bytes INTEGER NOT NULL,
            files INTEGER NOT NULL, bytes INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS file_entries (name TEXT PRIMARY KEY, data BLOB NOT NULL) WITHOUT ROWID;
            CREATE TRIGGER IF NOT EXISTS file_added AFTER INSERT ON file_entries BEGIN
                UPDATE file_limits SET files=files+1, bytes=bytes+length(new.data); END;
            CREATE TRIGGER IF NOT EXISTS file_removed AFTER DELETE ON file_entries BEGIN
                UPDATE file_limits SET files=files-1, bytes=bytes-length(old.data); END;
            CREATE TRIGGER IF NOT EXISTS file_changed AFTER UPDATE OF data ON file_entries BEGIN
                UPDATE file_limits SET bytes=bytes-length(old.data)+length(new.data); END;").map_err(failure)?;
        tx.execute(
            "INSERT INTO file_limits VALUES(1,?1,?2,0,0) ON CONFLICT(id) DO NOTHING",
            limits,
        )
        .map_err(failure)?;
        let configured = tx
            .query_row(
                "SELECT max_files,max_bytes FROM file_limits WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(failure)?;
        if limits != configured {
            return Err(FileFailure::Invalid);
        }
        tx.commit().map_err(failure)?;
        Ok(Self(db))
    }
}

impl FileStore for SqliteFileStore {
    fn snapshot(&self, name: &FilePath, maximum: usize) -> Result<FileBytes, FileFailure> {
        let mut stmt = self.0.prepare("SELECT length(data), CASE WHEN length(data)<=?2 THEN data END FROM file_entries WHERE name=?1").map_err(failure)?;
        let mut rows = stmt
            .query(params![
                name.as_str(),
                i64::try_from(maximum).unwrap_or(i64::MAX)
            ])
            .map_err(failure)?;
        let row = rows.next().map_err(failure)?.ok_or(FileFailure::Missing)?;
        if row.get::<_, usize>(0).map_err(failure)? > maximum {
            return Err(FileFailure::Resource);
        }
        Ok(FileBytes::from(
            row.get_ref(1)
                .map_err(failure)?
                .as_blob()
                .map_err(|_| FileFailure::Io)?,
        ))
    }

    fn commit(
        &mut self,
        name: &FilePath,
        data: FileBytes,
        replace: bool,
    ) -> Result<(), FileFailure> {
        let size = i64::from(u32::try_from(data.len()).map_err(|_| FileFailure::Resource)?);
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(failure)?;
        let old: Option<i64> = tx
            .query_row(
                "SELECT length(data) FROM file_entries WHERE name=?1",
                [name.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(failure)?;
        if old.is_some() && !replace {
            return Err(FileFailure::Exists);
        }
        let (slots, bytes): (i64, i64) = tx
            .query_row(
                "SELECT max_files-files, max_bytes-bytes FROM file_limits WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(failure)?;
        if (old.is_none() && slots < 1) || size - old.unwrap_or(0) > bytes {
            return Err(FileFailure::Resource);
        }
        tx.execute("INSERT INTO file_entries VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET data=excluded.data",
            params![name.as_str(), &*data]).map_err(failure)?;
        tx.commit().map_err(failure)
    }

    fn delete(&mut self, name: &FilePath) -> Result<(), FileFailure> {
        match self
            .0
            .execute("DELETE FROM file_entries WHERE name=?1", [name.as_str()])
            .map_err(failure)?
        {
            0 => Err(FileFailure::Missing),
            _ => Ok(()),
        }
    }

    fn rename(&mut self, old: &FilePath, new: &FilePath) -> Result<(), FileFailure> {
        match self.0.execute(
            "UPDATE file_entries SET name=?2 WHERE name=?1",
            [old.as_str(), new.as_str()],
        ) {
            Ok(0) => Err(FileFailure::Missing),
            Ok(_) => Ok(()),
            Err(e) if e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) => {
                Err(FileFailure::Exists)
            }
            Err(e) => Err(failure(e)),
        }
    }

    fn directory(
        &self,
        prefix: &str,
        after: Option<&str>,
        maximum: usize,
    ) -> Result<Vec<FileMetadata>, FileFailure> {
        let (sql, lower) = match after {
            Some(marker) if marker >= prefix => (
                "SELECT name,length(data) FROM file_entries WHERE name>?1 ORDER BY name LIMIT ?2",
                marker,
            ),
            _ => (
                "SELECT name,length(data) FROM file_entries WHERE name>=?1 ORDER BY name LIMIT ?2",
                prefix,
            ),
        };
        let mut stmt = self.0.prepare(sql).map_err(failure)?;
        let mut rows = stmt
            .query(params![lower, i64::try_from(maximum).unwrap_or(i64::MAX)])
            .map_err(failure)?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(failure)? {
            let name = row
                .get_ref(0)
                .map_err(failure)?
                .as_str()
                .map_err(|_| FileFailure::Io)?;
            if !name.starts_with(prefix) {
                break;
            }
            result.try_reserve(1).map_err(|_| FileFailure::Resource)?;
            result.push(FileMetadata {
                name: FilePath::new(name)?,
                size: row.get(1).map_err(failure)?,
            });
        }
        Ok(result)
    }
}
