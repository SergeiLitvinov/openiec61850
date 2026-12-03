//! One fixed-size request per mutually authenticated TLS 1.3 connection.
//! Endpoints own certificate validation, socket deadlines and enrollment.
use super::{GroupKeyId, GroupKeyStore};
use crate::{
    SessionError,
    gmac64::{Gmac64Key, KeyUse},
};
use rustls::{ClientConnection, ProtocolVersion, ServerConnection, StreamOwned};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
const FETCH: u8 = 1;
const SIGN: u8 = 2;
const VERIFY: u8 = 3;

/// One authority endpoint per admitted group. The certificate policy is queried
/// for every request. A vault failure or missing/revoked membership denies delivery.
/// Use a fresh TLS stream for each call with a bounded read/write deadline.
/// # Errors
/// Handshake, framing or transport failure. Authorization refusals yield a wire denial.
pub fn serve_once<S: Read + Write>(
    stream: StreamOwned<ServerConnection, S>,
    store: &GroupKeyStore,
    member: impl FnOnce([u8; 32]) -> bool,
    load: impl FnOnce(GroupKeyId) -> Result<Zeroizing<[u8; 32]>, SessionError>,
) -> Result<(), SessionError> {
    serve_with_policy(stream, store, member, load, false)
}

/// Serve enrolled receivers permitted to continue verification for up to two
/// seconds after disconnect or withdrawal. Select this per group by policy.
/// # Errors
/// Same transport and authentication errors as `serve_once`.
pub fn serve_with_policy<S: Read + Write>(
    mut stream: StreamOwned<ServerConnection, S>,
    store: &GroupKeyStore,
    member: impl FnOnce([u8; 32]) -> bool,
    load: impl FnOnce(GroupKeyId) -> Result<Zeroizing<[u8; 32]>, SessionError>,
    allow_blocks: bool,
) -> Result<(), SessionError> {
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|_| SessionError::Key)?;
    }
    if stream.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(SessionError::Key);
    }
    let cert = stream
        .conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(SessionError::Key)?;
    let identity = Sha256::digest(cert.as_ref()).into();
    let mut req = [0u8; 57];
    stream.read_exact(&mut req).map_err(|_| SessionError::Key)?;
    let result = (|| {
        if !member(identity)
            || &req[..4] != b"RGK1"
            || req[4..20] != store.group_id().map_err(|_| SessionError::Key)?
        {
            return Err(SessionError::Key);
        }
        let (id, active) = store.current().map_err(|_| SessionError::Key)?;
        if !active {
            return Err(SessionError::Key);
        }
        if req[20] == FETCH {
            if req[21..] != [0; 36] {
                return Err(SessionError::Format);
            }
            let key = load(id)?;
            if Sha256::digest(key.as_slice()).as_slice() != id.fingerprint
                || store.current().map_err(|_| SessionError::Key)? != (id, true)
            {
                return Err(SessionError::Key);
            }
            return Ok(Some((id, key)));
        }
        if req[21..25] != id.generation.to_be_bytes() || req[25..] != id.fingerprint {
            return Err(SessionError::Key);
        }
        if allow_blocks && req[20] == crate::gmac64::BLOCK_OP {
            store.reserve_verifications(id, crate::gmac64::BLOCK_ATTEMPTS)?;
            return Ok(None);
        }
        let usage = match req[20] {
            SIGN => KeyUse::Sign,
            VERIFY => KeyUse::Verify,
            _ => return Err(SessionError::Format),
        };
        store.authorize(id, usage)?;
        Ok(None)
    })();
    stream
        .write_all(&[u8::from(result.is_err())])
        .map_err(|_| SessionError::Key)?;
    if let Ok(Some((id, key))) = result {
        stream
            .write_all(&id.generation.to_be_bytes())
            .and_then(|()| stream.write_all(key.as_slice()))
            .map_err(|_| SessionError::Key)?;
    }
    stream.flush().map_err(|_| SessionError::Key)
}

/// Group membership received over an authenticated channel. Key bytes are cleared on drop.
pub struct DeviceKey {
    group: [u8; 16],
    authority: [u8; 32],
    id: GroupKeyId,
    key: Key,
}
impl DeviceKey {
    /// Fetch the current key from the pinned group authority. Pins come from enrollment.
    /// # Errors
    /// Wrong authority, group, TLS version, membership refusal or incomplete response.
    pub fn fetch<S: Read + Write>(
        stream: StreamOwned<ClientConnection, S>,
        group: [u8; 16],
        authority: [u8; 32],
    ) -> Result<Self, SessionError> {
        let mut stream = request(stream, group, authority, FETCH, None)?;
        let mut generation = [0; 4];
        let mut key = Zeroizing::new([0; 32]);
        stream
            .read_exact(&mut generation)
            .and_then(|()| stream.read_exact(key.as_mut()))
            .map_err(|_| SessionError::Key)?;
        let id = GroupKeyId {
            generation: u32::from_be_bytes(generation),
            fingerprint: Sha256::digest(key.as_slice()).into(),
        };
        Ok(Self {
            group,
            authority,
            id,
            key,
        })
    }
    /// Installed key identity for the receiver generation and nonce policy.
    pub fn id(&self) -> GroupKeyId {
        self.id
    }
    /// Acquire a bounded receive-only block using one mutually authenticated exchange.
    /// # Errors
    /// Missing admission, expired request, quota exhaustion or TLS failure.
    pub fn reserve_receiver<'a, S: Read + Write>(
        &'a self,
        now_ms: impl Fn() -> u64 + 'a,
        connect: impl FnOnce() -> Result<StreamOwned<ClientConnection, S>, SessionError>,
    ) -> Result<Gmac64Key<'a, impl Fn(KeyUse) -> Result<(), SessionError> + 'a>, SessionError> {
        crate::gmac64::reserve_receiver(
            self.group,
            self.id.generation,
            &self.key,
            now_ms,
            |bytes| send_request(connect()?, self.authority, bytes).map(|_| ()),
        )
    }
    /// Gate each new cryptographic operation on a fresh TLS authorization. A lost
    /// reply may burn a verification attempt. There is no offline grace or implicit retry.
    /// # Errors
    /// Key binding failure. Unavailable or refusing authority fails the operation.
    pub fn bind<
        'a,
        S: Read + Write + 'a,
        F: Fn() -> Result<StreamOwned<ClientConnection, S>, SessionError> + 'a,
    >(
        &'a self,
        connect: F,
    ) -> Result<Gmac64Key<'a, impl Fn(KeyUse) -> Result<(), SessionError> + 'a>, SessionError> {
        Gmac64Key::new(self.id.generation, self.key.as_slice(), move |usage| {
            let op = match usage {
                KeyUse::Sign => SIGN,
                KeyUse::Verify => VERIFY,
            };
            request(connect()?, self.group, self.authority, op, Some(self.id)).map(|_| ())
        })
    }
}
fn request<S: Read + Write>(
    stream: StreamOwned<ClientConnection, S>,
    group: [u8; 16],
    authority: [u8; 32],
    op: u8,
    id: Option<GroupKeyId>,
) -> Result<StreamOwned<ClientConnection, S>, SessionError> {
    let mut bytes = [0; 57];
    bytes[..4].copy_from_slice(b"RGK1");
    bytes[4..20].copy_from_slice(&group);
    bytes[20] = op;
    if let Some(id) = id {
        bytes[21..25].copy_from_slice(&id.generation.to_be_bytes());
        bytes[25..].copy_from_slice(&id.fingerprint);
    }
    send_request(stream, authority, &bytes)
}
fn send_request<S: Read + Write>(
    mut stream: StreamOwned<ClientConnection, S>,
    authority: [u8; 32],
    bytes: &[u8; 57],
) -> Result<StreamOwned<ClientConnection, S>, SessionError> {
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|_| SessionError::Key)?;
    }
    let cert = stream
        .conn
        .peer_certificates()
        .and_then(|chain| chain.first())
        .ok_or(SessionError::Key)?;
    if stream.conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
        || Sha256::digest(cert.as_ref()).as_slice() != authority
    {
        return Err(SessionError::Key);
    }
    let mut status = [1];
    stream
        .write_all(bytes)
        .and_then(|()| stream.flush())
        .and_then(|()| stream.read_exact(&mut status))
        .map_err(|_| SessionError::Key)?;
    if status != [0] {
        return Err(SessionError::Key);
    }
    Ok(stream)
}
