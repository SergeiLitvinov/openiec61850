//! Host-local GMAC-64 key authority. One database per group, shared by all
//! processes using its keys. Store secrets in a separate trusted vault.
use super::{EpochStoreError, SqliteNonceEpochs};
use crate::{
    SessionError,
    gmac64::{GMAC64_VERIFICATION_LIMIT, Gmac64Key, KeyUse},
};
use rusqlite::{Connection, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::Zeroizing;

/// A durable issuance, rotation, revocation and attempt ledger. Protect the
/// file from rollback; restoring an old copy can revive a key or its budget.
pub struct GroupKeyStore(Connection);

const SCHEMA: &str = "CREATE TABLE group_key (
            id INTEGER PRIMARY KEY CHECK(id=1), generation INTEGER NOT NULL,
            fingerprint BLOB NOT NULL, active INTEGER NOT NULL CHECK(active IN (0,1)),
            remaining INTEGER NOT NULL CHECK(remaining BETWEEN 0 AND 536870912));
            INSERT INTO group_key VALUES(1,0,zeroblob(32),0,0);";
#[cfg(feature = "group-key-tls")]
pub mod delivery;
mod witness;
pub use witness::GroupRecoveryPoint;

/// Public key reference. The fingerprint identifies the secret in the vault.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupKeyId {
    /// Monotonically increasing generation, also the session wire key ID.
    pub generation: u32,
    /// SHA-256 of the randomly generated 256-bit group key.
    pub fingerprint: [u8; 32],
}
impl core::fmt::Debug for GroupKeyId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GroupKeyId { .. }")
    }
}

impl GroupKeyStore {
    /// Create an empty authority for a new group. Never overwrites a database.
    /// # Errors
    /// File creation or SQLite initialization failure.
    pub fn provision(path: &Path) -> Result<Self, EpochStoreError> {
        let db = SqliteNonceEpochs::create(path)?;
        db.execute_batch(SCHEMA)?;
        Ok(Self(db))
    }
    /// Open an existing authority and enforce an independently retained generation floor.
    /// # Errors
    /// Missing or invalid state, or rollback below the floor.
    pub fn open(path: &Path, minimum_generation: u32) -> Result<Self, EpochStoreError> {
        let store = Self(SqliteNonceEpochs::connect(path)?);
        if store.0.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='witness_identity')",
            [],
            |row| row.get::<_, bool>(0),
        )? {
            return Err(EpochStoreError::InvalidState);
        }
        if store.current()?.0.generation < minimum_generation {
            return Err(EpochStoreError::RolledBack);
        }
        Ok(store)
    }
    /// Read the current identifier and whether it is authorized.
    /// # Errors
    /// Missing or malformed database state.
    pub fn current(&self) -> Result<(GroupKeyId, bool), EpochStoreError> {
        Ok(self.0.query_row(
            "SELECT generation,fingerprint,active FROM group_key WHERE id=1",
            [],
            |row| {
                Ok((
                    GroupKeyId {
                        generation: row.get(0)?,
                        fingerprint: row.get(1)?,
                    },
                    row.get(2)?,
                ))
            },
        )?)
    }
    /// Issue the first key (expected generation zero) or rotate an existing generation.
    /// The vault callback must durably store by fingerprint before returning success.
    /// A failed commit may leave an inactive vault entry; only the database authorizes use.
    /// Original authorization and budget survive a failed rotation. Provision recipients
    /// over the application's authenticated channel after this operation commits.
    /// # Errors
    /// Stale generation, exhausted ID space, invalid limit, RNG, vault or database failure.
    pub fn issue(
        &mut self,
        expected: u32,
        limit: u32,
        store: impl FnOnce(GroupKeyId, &[u8; 32]) -> Result<(), EpochStoreError>,
    ) -> Result<GroupKeyId, EpochStoreError> {
        if !(1..=GMAC64_VERIFICATION_LIMIT).contains(&limit) {
            return Err(EpochStoreError::InvalidState);
        }
        let generation = expected.checked_add(1).ok_or(EpochStoreError::Exhausted)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: u32 =
            tx.query_row("SELECT generation FROM group_key WHERE id=1", [], |r| {
                r.get(0)
            })?;
        if current != expected {
            return Err(EpochStoreError::InvalidState);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| EpochStoreError::InvalidState)?;
        let id = GroupKeyId {
            generation,
            fingerprint: Sha256::digest(key.as_slice()).into(),
        };
        store(id, &key)?;
        tx.execute(
            "UPDATE group_key SET generation=?1,fingerprint=?2,active=1,remaining=?3 WHERE id=1",
            params![generation, id.fingerprint, limit],
        )?;
        tx.commit()?;
        Ok(id)
    }
    /// Revoke this exact generation. Repeated revocation is idempotent.
    /// # Errors
    /// Foreign key or storage failure.
    pub fn revoke(&self, id: GroupKeyId) -> Result<(), EpochStoreError> {
        if self.0.execute(
            "UPDATE group_key SET active=0 WHERE id=1 AND generation=?1 AND fingerprint=?2",
            params![id.generation, id.fingerprint],
        )? != 1
        {
            return Err(EpochStoreError::InvalidState);
        }
        Ok(())
    }
    /// Bind key material retrieved from the vault. Recheck durable authority for
    /// every sign/verify, including keys bound in another process before rotation.
    /// Calls are synchronous. A successfully admitted operation can finish after revocation.
    /// # Errors
    /// Stale or revoked key, wrong secret, or unavailable authority.
    pub fn bind<'a>(
        &'a self,
        id: GroupKeyId,
        key: &'a [u8; 32],
    ) -> Result<Gmac64Key<'a, impl Fn(KeyUse) -> Result<(), SessionError> + 'a>, SessionError> {
        if self.current().map_err(|_| SessionError::Key)? != (id, true)
            || Sha256::digest(key).as_slice() != id.fingerprint
        {
            return Err(SessionError::Key);
        }
        Gmac64Key::new(id.generation, key, move |usage| self.authorize(id, usage))
    }

    pub(super) fn authorize(&self, id: GroupKeyId, usage: KeyUse) -> Result<(), SessionError> {
        if usage == KeyUse::Sign {
            if self.current().map_err(|_| SessionError::Key)? == (id, true) {
                return Ok(());
            }
            return Err(SessionError::Key);
        }
        self.reserve_verifications(id, 1)
    }
    /// Start an independent device enrollment for the current group generation.
    /// Deliver the fresh returned channel secret through trusted commissioning.
    /// Never restore an earlier enrollment after either endpoint restarts.
    /// # Errors
    /// Missing group witness, inactive generation, or unavailable OS entropy.
    pub fn enroll_receiver_channel(
        &self,
        id: GroupKeyId,
    ) -> Result<(crate::grant_channel::Authority, Zeroizing<[u8; 32]>), EpochStoreError> {
        if self.current()? != (id, true) {
            return Err(EpochStoreError::InvalidState);
        }
        let mut key = Zeroizing::new([0; 32]);
        getrandom::getrandom(key.as_mut()).map_err(|_| EpochStoreError::InvalidState)?;
        let authority = crate::grant_channel::Authority::new(
            &key,
            self.group_id()?,
            id.generation,
            id.fingerprint,
        );
        Ok((authority, key))
    }
    /// Authenticate a cold-start request, verify membership and load the active key via the callback.
    /// Cache the returned offer and retain its authority as pending until key confirmation.
    /// Supply a trusted publisher checkpoint as the first admissible sequence for this source.
    ///
    /// # Errors
    /// Revoked or stale generation, incompatible vault contents, or storage failure.
    pub fn offer_enrollment(
        &self,
        root: &[u8; 32],
        request: &crate::enrollment::Request,
        first_sequence: u32,
        authorized_load: impl FnOnce(GroupKeyId) -> Result<Zeroizing<[u8; 32]>, SessionError>,
    ) -> Result<(crate::enrollment::Offer, crate::grant_channel::Authority), SessionError> {
        crate::enrollment::authenticate(root, request)?;
        let (id, active) = self.current().map_err(|_| SessionError::Key)?;
        if !active {
            return Err(SessionError::Key);
        }
        let traffic = authorized_load(id)?;
        if Sha256::digest(traffic.as_slice()).as_slice() != id.fingerprint {
            return Err(SessionError::Key);
        }
        let (authority, session) = self
            .enroll_receiver_channel(id)
            .map_err(|_| SessionError::Key)?;
        let mut salt = [0; 16];
        getrandom::getrandom(&mut salt).map_err(|_| SessionError::Key)?;
        let offer = crate::enrollment::offer(
            root,
            request,
            salt,
            &crate::enrollment::Credentials {
                group: self.group_id().map_err(|_| SessionError::Key)?,
                generation: id.generation,
                floor: first_sequence,
                session: *session,
                traffic: *traffic,
            },
        )?;
        Ok((offer, authority))
    }
    /// Reserve a full embedded receiver block for an authenticated enrolled member.
    /// # Errors
    /// Revoked or stale generation, exhausted budget, or storage failure.
    pub fn reserve_receiver_block(&self, id: GroupKeyId) -> Result<(), SessionError> {
        self.reserve_verifications(id, crate::gmac64::BLOCK_ATTEMPTS)
    }
    fn reserve_verifications(&self, id: GroupKeyId, count: u32) -> Result<(), SessionError> {
        let admitted = self
            .0
            .execute(
                "UPDATE group_key SET remaining=remaining-?3
                 WHERE id=1 AND generation=?1 AND fingerprint=?2 AND active=1 AND remaining>=?3",
                params![id.generation, id.fingerprint, count],
            )
            .map_err(|_| SessionError::Key)?;
        if admitted == 1 {
            Ok(())
        } else {
            Err(SessionError::Key)
        }
    }
}
