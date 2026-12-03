//! PostgreSQL counter bound to the authenticated login by the database owner.
use super::{ExternalNonceCounter, NonceEpochCheckpoint};
use std::{path::PathBuf, process::Command, string::String};

/// Run the installed PostgreSQL client outside the packet-processing loop.
/// Use a trusted absolute executable path and a libpq service profile with a
/// fixed database, endpoint, login and verified TLS for remote connections.
pub struct PostgresNonceCounter {
    psql: PathBuf,
    service: String,
}

/// No subprocess diagnostics or connection details are exposed to callers.
#[derive(Debug, PartialEq, Eq)]
pub enum PostgresCounterError {
    /// Invalid executable path or empty service profile name.
    Configuration,
    /// Access, transport or commit could not be confirmed.
    Unconfirmed,
    /// Unexpected database result.
    InvalidResponse,
}
impl core::fmt::Display for PostgresCounterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PostgreSQL nonce counter: {self:?}")
    }
}
impl core::error::Error for PostgresCounterError {}

impl PostgresNonceCounter {
    /// Bind this handle to a preconfigured libpq service.
    /// # Errors
    /// The executable path must be absolute and the service name nonempty.
    pub fn new(psql: PathBuf, service: String) -> Result<Self, PostgresCounterError> {
        if !psql.is_absolute() || service.trim().is_empty() {
            return Err(PostgresCounterError::Configuration);
        }
        Ok(Self { psql, service })
    }

    fn query(&self, sql: &str) -> Result<String, PostgresCounterError> {
        let output = Command::new(&self.psql)
            .args(["-X", "-w", "-qAt", "-v", "ON_ERROR_STOP=1", "-c", sql])
            .env("PGSERVICE", &self.service)
            .env("PGCONNECT_TIMEOUT", "5")
            .output()
            .map_err(|_| PostgresCounterError::Unconfirmed)?;
        // PostgreSQL can report an interrupted synchronous wait as a warning
        // after a local commit. Such an outcome cannot authorize a nonce.
        if !output.status.success() || !output.stderr.is_empty() {
            return Err(PostgresCounterError::Unconfirmed);
        }
        String::from_utf8(output.stdout).map_err(|_| PostgresCounterError::InvalidResponse)
    }
}

impl NonceEpochCheckpoint for PostgresNonceCounter {
    type Error = PostgresCounterError;
    fn advance(&mut self, candidate: u64) -> Result<bool, Self::Error> {
        match self
            .query(&std::format!(
                "SET LOCAL client_min_messages=warning; \
                    DO $$ BEGIN IF current_setting('synchronous_commit') <> 'remote_apply' THEN \
                    SET LOCAL synchronous_commit=on; END IF; END $$; \
                    SELECT nonce_authority.advance({candidate})"
            ))?
            .trim()
        {
            "t" => Ok(true),
            "f" => Ok(false),
            _ => Err(PostgresCounterError::InvalidResponse),
        }
    }
}
impl ExternalNonceCounter for PostgresNonceCounter {
    fn watermark(&mut self) -> Result<u64, Self::Error> {
        self.query("SELECT nonce_authority.watermark()")?
            .trim()
            .parse()
            .map_err(|_| PostgresCounterError::InvalidResponse)
    }
}
