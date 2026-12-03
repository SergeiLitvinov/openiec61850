//! Device-specific PSK enrollment for the polling grant channel. Install a unique
//! random 32-byte root per device/authority pair through trusted provisioning.
//! One request is outstanding per device. Retransmit exact bytes for that request.
use crate::SessionError as E;
use aes_gcm::{Aes256Gcm, KeyInit, aead::AeadInPlace};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Authenticated boot nonce and attempt counter.
pub type Request = [u8; 60];
/// Response salt, encrypted enrollment and full authentication tag.
pub type Offer = [u8; 120];
fn mac(key: &[u8; 32], domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key size");
    h.update(domain);
    for part in parts {
        h.update(part);
    }
    h.finalize().into_bytes().into()
}
/// One non-cloneable attempt. Use hardware entropy for a fresh 16-byte boot nonce
/// and never repeat an attempt number during that boot. Drop on timeout or reset.
pub struct Attempt {
    request: Request,
}
impl Attempt {
    /// Begin an attempt for the provisioned authority.
    pub fn new(root: &[u8; 32], boot: [u8; 16], counter: u64) -> Self {
        let mut request = [0; 60];
        request[..4].copy_from_slice(b"RGE1");
        request[4..20].copy_from_slice(&boot);
        request[20..28].copy_from_slice(&counter.to_be_bytes());
        let tag = mac(root, b"request", &[&request[..28]]);
        request[28..].copy_from_slice(&tag);
        Self { request }
    }
    /// Immutable request for retries.
    pub fn request(&self) -> &Request {
        &self.request
    }
    /// Open only for an outstanding attempt. On success the caller must retire
    /// this attempt before initializing any sequence numbers with the session key.
    /// # Errors
    /// Authentication failure, foreign attempt or malformed offer.
    pub fn finish(self, root: &[u8; 32], offer: &Offer) -> Result<Credentials, E> {
        let salt = &offer[..16];
        let k = mac(root, b"enrollment envelope", &[&self.request, salt]);
        let mut plain = [0; 88];
        plain.copy_from_slice(&offer[16..104]);
        Aes256Gcm::new((&k).into())
            .decrypt_in_place_detached(
                (&[0; 12]).into(),
                &self.request,
                &mut plain,
                (&offer[104..]).into(),
            )
            .map_err(|_| E::Authentication)?;
        Ok(Credentials {
            group: plain[..16].try_into().map_err(|_| E::Format)?,
            generation: u32::from_be_bytes(plain[16..20].try_into().map_err(|_| E::Format)?),
            floor: u32::from_be_bytes(plain[20..24].try_into().map_err(|_| E::Format)?),
            traffic: plain[24..56].try_into().map_err(|_| E::Format)?,
            session: plain[56..].try_into().map_err(|_| E::Format)?,
        })
    }
}
/// Fresh enrollment and publisher-provided first admissible sequence for this source.
pub struct Credentials {
    /// Group identity.
    pub group: [u8; 16],
    /// Active traffic-key generation.
    pub generation: u32,
    /// First publishable sequence after the trusted publisher checkpoint.
    pub floor: u32,
    /// Group traffic key.
    pub traffic: [u8; 32],
    /// Fresh pairwise grant key valid only for this enrollment.
    pub session: [u8; 32],
}
/// Authenticate before performing membership lookup, vault access or allocating a slot.
/// # Errors
/// Wrong root, marker or MAC.
pub fn authenticate(root: &[u8; 32], request: &Request) -> Result<(), E> {
    if &request[..4] == b"RGE1"
        && bool::from(
            mac(root, b"request", &[&request[..28]])
                .as_slice()
                .ct_eq(&request[28..]),
        )
    {
        Ok(())
    } else {
        Err(E::Authentication)
    }
}
/// Seal an authorized enrollment. Generate a fresh random salt AND session key
/// per new offer (including after authority restart). Cache exact bytes for retries.
/// # Errors
/// Invalid request or encryption failure.
pub fn offer(
    root: &[u8; 32],
    request: &Request,
    salt: [u8; 16],
    c: &Credentials,
) -> Result<Offer, E> {
    authenticate(root, request)?;
    let k = mac(root, b"enrollment envelope", &[request, &salt]);
    let mut out = [0; 120];
    out[..16].copy_from_slice(&salt);
    out[16..32].copy_from_slice(&c.group);
    out[32..36].copy_from_slice(&c.generation.to_be_bytes());
    out[36..40].copy_from_slice(&c.floor.to_be_bytes());
    out[40..72].copy_from_slice(&c.traffic);
    out[72..104].copy_from_slice(&c.session);
    let tag = Aes256Gcm::new((&k).into())
        .encrypt_in_place_detached((&[0; 12]).into(), request, &mut out[16..104])
        .map_err(|_| E::Authentication)?;
    out[104..].copy_from_slice(&tag);
    Ok(out)
}
