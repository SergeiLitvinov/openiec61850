//! Hosted receiver. Local project format for signed provisioning, not an IEC wire format.
//! Protect the SQLite file and keep independent rollback floors outside its backup domain.
use super::{ClockSample, Grant, ManagedStream, Protection, ScheduleError, Signature, policy};
use crate::sqlite_epochs::{EpochStoreError, SqliteNonceEpochs};
use hmac::{Hmac, Mac};
use openiec61850_ethernet::{
    apdu::{SvNumericEncoding, decode_goose_apdu, decode_timestamped_sv},
    goose::{GooseObservation, GooseSubscriberConfig},
    replay::{GooseReplay, SvReplay},
    sampled_values::SampledValuesSubscriberConfig,
};
use p256::ecdsa::{Signature as Proof, VerifyingKey, signature::hazmat::PrehashVerifier};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{path::Path, vec::Vec};
use subtle::ConstantTimeEq;

/// Pair the host UTC clock with elapsed time since construction. The deployment
/// must independently confirm synchronization and clock quality on every read.
/// A suspend gap on platforms where Instant stops will trip the drift guard.
pub fn host_clock(mut trusted: impl FnMut() -> bool) -> impl FnMut() -> Option<ClockSample> {
    use std::time::{Instant, SystemTime, UNIX_EPOCH};
    let start = Instant::now();
    move || {
        if !trusted() {
            return None;
        }
        let utc = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
        Some(ClockSample {
            utc_ms: u64::try_from(utc.as_millis()).ok()?,
            monotonic_ms: u64::try_from(start.elapsed().as_millis()).ok()?,
        })
    }
}

/// Policy for a single source and data set. Never share a scope between publishers.
#[derive(Clone, Copy)]
pub enum Policy {
    /// GOOSE supervision policy.
    Goose(GooseSubscriberConfig),
    /// Timestamped SV, with locally selected integer encoding.
    Sv(SampledValuesSubscriberConfig, SvNumericEncoding),
}

/// Pinned provisioning and checkpoint credentials. Keep the MAC key independent of traffic keys.
pub struct Binding<'a> {
    /// Stable identifier for the publisher, schema and admission policy.
    pub scope: [u8; 16],
    /// Local APPID.
    pub app_id: u16,
    /// Expected protocol and subscriber settings.
    pub policy: Policy,
    /// SEC1 compressed public key of the authority.
    pub authority: &'a [u8; 33],
    /// Local secret for authenticating the database.
    pub storage_key: &'a [u8; 32],
}

/// A complete replacement or revocation, delivered through a confidential channel.
pub enum Update<'a> {
    /// Active and optional successor grants.
    Install(Grant<'a>, Option<Grant<'a>>),
    /// Revoke both grants.
    Withdraw,
}

/// Outcome of a verified receive. Only new observations should trigger application effects.
#[derive(Debug, PartialEq, Eq)]
pub enum Delivery {
    /// GOOSE state or supervision refresh.
    Goose(GooseObservation),
    /// All samples advanced.
    Samples,
}

/// Failure before delivery.
#[derive(Debug)]
pub enum Error {
    /// Invalid authority or update signature.
    Authority,
    /// Altered, stale, inconsistent or concurrently replaced state.
    State,
    /// Failed storage operation.
    Storage(EpochStoreError),
    /// Clock, key or packet authentication error.
    Schedule(ScheduleError),
    /// Malformed, stale, repeated or locally inadmissible APDU.
    Rejected,
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Self::Storage(e.into())
    }
}
impl From<ScheduleError> for Error {
    fn from(e: ScheduleError) -> Self {
        Self::Schedule(e)
    }
}

impl Binding<'_> {
    fn kind(&self) -> u16 {
        match self.policy {
            Policy::Goose(_) => 0x88b8,
            Policy::Sv(..) => 0x88ba,
        }
    }

    fn identity(&self) -> Sha256 {
        let hash = Sha256::new()
            .chain_update(b"openiec61850/l2/v1")
            .chain_update(self.scope)
            .chain_update(self.authority)
            .chain_update(self.kind().to_be_bytes())
            .chain_update(self.app_id.to_be_bytes());
        match self.policy {
            Policy::Goose(c) => hash
                .chain_update(c.configuration_revision.to_be_bytes())
                .chain_update(c.maximum_time_allowed_to_live_ms.to_be_bytes())
                .chain_update([
                    u8::from(c.accept_simulation),
                    u8::from(c.accept_needs_commissioning),
                ]),
            Policy::Sv(c, enc) => hash
                .chain_update(c.configuration_revision.to_be_bytes())
                .chain_update(c.sample_count_wrap.to_be_bytes())
                .chain_update((c.max_sample_octets as u64).to_be_bytes())
                .chain_update([
                    u8::from(c.accept_unsynchronized),
                    match enc {
                        SvNumericEncoding::BerInteger => 0,
                        SvNumericEncoding::FixedWidth => 1,
                        SvNumericEncoding::FixedWidthMode8 => 2,
                    },
                ]),
        }
    }

    /// SHA-256 prehash to sign with ECDSA P-256 at the trusted authority.
    /// # Errors
    /// Unsupported protection profile.
    pub fn digest(&self, revision: u64, update: &Update<'_>) -> Result<[u8; 32], Error> {
        let mut h = self
            .identity()
            .chain_update(b"update")
            .chain_update(revision.to_be_bytes());
        match update {
            Update::Withdraw => h.update([0]),
            Update::Install(first, next) => {
                h.update([1 + u8::from(next.is_some())]);
                for g in core::iter::once(first).chain(next.iter()) {
                    policy(&g.key).map_err(ScheduleError::Packet)?;
                    h.update(g.starts.to_be_bytes());
                    h.update(g.ends.to_be_bytes());
                    h.update(g.key.key_id().to_be_bytes());
                    h.update([match g.key.profile().signature {
                        Signature::HmacSha256_128 => 1,
                        Signature::HmacSha256_256 => 2,
                        Signature::AesGmac128 => 3,
                        _ => return Err(Error::Authority),
                    }]);
                    h.update(g.key.key_digest());
                }
            }
        }
        Ok(h.finalize().into())
    }

    fn tag(&self, revision: u64, utc: u64, serial: u64, apdu: &[u8]) -> Result<[u8; 32], Error> {
        let mut h = Hmac::<Sha256>::new_from_slice(self.storage_key).map_err(|_| Error::State)?;
        h.update(&self.identity().finalize());
        h.update(&revision.to_be_bytes());
        h.update(&utc.to_be_bytes());
        h.update(&serial.to_be_bytes());
        h.update(apdu);
        Ok(h.finalize().into_bytes().into())
    }

    /// Create a new empty journal exactly once at a trusted commissioning boundary.
    /// # Errors
    /// Invalid public key, existing file or database failure.
    pub fn provision(&self, path: &Path) -> Result<(), Error> {
        VerifyingKey::from_sec1_bytes(self.authority).map_err(|_| Error::Authority)?;
        let db = SqliteNonceEpochs::create(path).map_err(Error::Storage)?;
        db.execute_batch("CREATE TABLE l2(id INTEGER PRIMARY KEY CHECK(id=1), revision BLOB NOT NULL, utc BLOB NOT NULL, serial BLOB NOT NULL, apdu BLOB NOT NULL, tag BLOB NOT NULL) STRICT")?;
        db.execute(
            "INSERT INTO l2 VALUES(1,?1,?1,?1,X'',?2)",
            params![[0u8; 8], self.tag(0, 0, 0, &[])?],
        )?;
        Ok(())
    }
}

impl Policy {
    fn advance(self, previous: &[u8], current: &[u8]) -> Result<Delivery, Error> {
        match self {
            Self::Goose(config) => {
                let mut replay = GooseReplay::new(config, 0).map_err(|_| Error::State)?;
                let mut check = |bytes: &[u8]| {
                    let pdu = decode_goose_apdu(bytes, Default::default()).ok()?;
                    replay.accept(&pdu, 0)
                };
                if !previous.is_empty() {
                    check(previous).ok_or(Error::State)?;
                }
                check(current).map(Delivery::Goose).ok_or(Error::Rejected)
            }
            Self::Sv(config, enc) => {
                let mut replay = SvReplay::new(config).map_err(|_| Error::State)?;
                let mut check = |bytes: &[u8]| {
                    decode_timestamped_sv(bytes, Default::default(), enc)
                        .is_ok_and(|(stamp, pdu)| replay.accept(stamp, pdu))
                };
                if !previous.is_empty() && !check(previous) {
                    return Err(Error::State);
                }
                if check(current) {
                    Ok(Delivery::Samples)
                } else {
                    Err(Error::Rejected)
                }
            }
        }
    }
}

/// One synchronous receiver. A failed write blocks all further use until reopen.
pub struct Receiver<'a, C> {
    db: Connection,
    binding: Binding<'a>,
    clock: C,
    keys: ManagedStream<'a>,
    previous: Vec<u8>,
    utc: u64,
    serial: u64,
    tag: Option<[u8; 32]>,
}

impl<'a, C: FnMut() -> Option<ClockSample>> Receiver<'a, C> {
    /// Restore the replay boundary, without restoring traffic keys. The clock callback
    /// must return None on loss of trust. Supply independently retained minimum revision and commit count.
    /// # Errors
    /// Missing, damaged or rolled back journal, wrong policy or untrusted time.
    pub fn open(
        path: &Path,
        binding: Binding<'a>,
        mut clock: C,
        max_drift_ms: u64,
        min_revision: u64,
        min_serial: u64,
    ) -> Result<Self, Error> {
        let db = SqliteNonceEpochs::connect(path).map_err(Error::Storage)?;
        let (revision, utc, previous, tag, serial) = db.query_row(
            "SELECT revision,utc,apdu,tag,serial FROM l2 WHERE id=1 AND length(apdu)<=1502",
            [],
            |row| {
                Ok((
                    u64::from_be_bytes(row.get(0)?),
                    u64::from_be_bytes(row.get(1)?),
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, [u8; 32]>(3)?,
                    u64::from_be_bytes(row.get(4)?),
                ))
            },
        )?;
        if revision < min_revision
            || serial < min_serial
            || !bool::from(binding.tag(revision, utc, serial, &previous)?.ct_eq(&tag))
        {
            return Err(Error::State);
        }
        let now = clock()
            .filter(|t| t.utc_ms >= utc)
            .ok_or(ScheduleError::Clock)?;
        let keys = ManagedStream::new(binding.kind(), binding.app_id, revision, now, max_drift_ms)?;
        Ok(Self {
            db,
            binding,
            clock,
            keys,
            previous,
            utc,
            serial,
            tag: Some(tag),
        })
    }

    fn commit(&mut self, utc: u64, new: Option<&[u8]>) -> Result<(), Error> {
        let old = self.tag.take().ok_or(Error::State)?;
        let revision = self.keys.revision();
        let data = new.unwrap_or(&self.previous);
        let serial = self.serial.checked_add(1).ok_or(Error::State)?;
        let tag = self.binding.tag(revision, utc, serial, data)?;
        if self.db.execute(
            "UPDATE l2 SET revision=?1,utc=?2,apdu=?3,tag=?4,serial=?6 WHERE id=1 AND tag=?5",
            params![
                revision.to_be_bytes(),
                utc.to_be_bytes(),
                data,
                tag,
                old,
                serial.to_be_bytes()
            ],
        )? != 1
        {
            return Err(Error::State);
        }
        self.tag = Some(tag);
        self.utc = utc;
        self.serial = serial;
        if let Some(bytes) = new {
            self.previous.clear();
            self.previous.extend_from_slice(bytes);
        }
        Ok(())
    }

    /// Current durable revision and commit count for external rollback protection.
    /// # Errors
    /// The last commit failed.
    pub fn floors(&self) -> Result<(u64, u64), Error> {
        self.tag.ok_or(Error::State)?;
        Ok((self.keys.revision(), self.serial))
    }

    /// Authenticate and durably commit a strictly newer revision. Signature is raw r||s.
    /// # Errors
    /// Invalid signature, rejected schedule or failed commit.
    pub fn apply(
        &mut self,
        revision: u64,
        update: Update<'a>,
        signature: &[u8; 64],
    ) -> Result<(), Error> {
        self.tag.ok_or(Error::State)?;
        VerifyingKey::from_sec1_bytes(self.binding.authority)
            .map_err(|_| Error::Authority)?
            .verify_prehash(
                &self.binding.digest(revision, &update)?,
                &Proof::from_slice(signature).map_err(|_| Error::Authority)?,
            )
            .map_err(|_| Error::Authority)?;
        match update {
            Update::Withdraw => self.keys.withdraw(revision)?,
            Update::Install(first, next) => self.keys.install(revision, first, next)?,
        }
        self.commit(self.utc, None)
    }

    /// Authenticate and check local source/schema/time admission, then replay.
    /// The predicate must have no delivery side effects. Deliver only after success.
    /// # Errors
    /// Clock, authentication, admission, replay or durable commit failure.
    pub fn receive<'p>(
        &mut self,
        packet: &'p [u8],
        admit: impl FnOnce(&[u8], ClockSample) -> bool,
    ) -> Result<(Delivery, &'p [u8]), Error> {
        self.tag.ok_or(Error::State)?;
        let now = (self.clock)();
        let data = self.keys.verify(now, packet)?.apdu;
        let time = now.ok_or(ScheduleError::Clock)?;
        if !admit(data, time) {
            return Err(Error::Rejected);
        }
        let outcome = self.binding.policy.advance(&self.previous, data)?;
        self.commit(time.utc_ms, Some(data))?;
        Ok((outcome, data))
    }
}
