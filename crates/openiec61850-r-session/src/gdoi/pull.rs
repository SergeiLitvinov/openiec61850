//! Pinned-certificate IKEv1 Main Mode and GROUPKEY-PULL for a single enrolled group.
//! This bounded profile uses group 14, AES-256-CBC, SHA-256 and ECDSA P-256.
#[cfg(feature = "gdoi-ca")]
pub mod authority;
mod wire;
use super::signed::{PushReceiver, Refused, TrafficKey, active_policy, integrity_key};
use crypto_bigint::modular::ConstMontyParams;
use crypto_bigint::{U256, U2048, const_monty_params, modular::ConstMontyForm};
use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use sha2::{Digest, Sha256};
use wire::{Chain, array, bounded, chain, decrypt, identity, kek_download, mac, message, policy};
use zeroize::Zeroize;

// RFC 3526 section 3, MODP group 14.
mod modulus {
    #![allow(
        long_running_const_eval,
        reason = "compile-time Montgomery constants for the RFC 3526 2048-bit modulus"
    )]
    use super::{U2048, const_monty_params};
    const_monty_params!(
        Modp14,
        U2048,
        concat!(
            "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
            "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
            "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
            "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
            "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
            "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
            "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"
        )
    );
}
use modulus::Modp14;

/// Caller-owned UDP datagram. Resend the exact pending bytes on a transport timeout.
pub type Datagram = heapless::Vec<u8, 1472>;
/// Trust and identity provisioned out of band. Center pin, subject and SEC1
/// public key must originate from the same previously validated certificate.
pub struct Identity<'a> {
    /// DER member certificate.
    pub certificate: &'a [u8],
    /// Member's DER subject name.
    pub subject: &'a [u8],
    /// Member's private signing key.
    pub secret: &'a [u8; 32],
    /// SHA-256 fingerprint of the authorized center leaf.
    pub center_pin: &'a [u8; 32],
    /// Center's DER subject name.
    pub center_subject: &'a [u8],
    /// Pinned center signing public key.
    pub center_public: &'a [u8],
}
#[cfg(feature = "gdoi-ca")]
impl<'a> Identity<'a> {
    /// Configure a member identity for `receive_with_authority`. The center
    /// subject stays authorized across CA-signed leaf replacements.
    pub fn for_authority(
        certificate: &'a [u8],
        subject: &'a [u8],
        secret: &'a [u8; 32],
        center_subject: &'a [u8],
    ) -> Self {
        Self {
            certificate,
            subject,
            secret,
            center_subject,
            center_pin: &[0; 32],
            center_public: &[],
        }
    }
}
/// Policy and key material installed only after HASH(4).
pub struct Registration {
    /// Receiver initialized with downloaded KEK and authenticated sequence floor.
    pub push: PushReceiver,
    /// Current traffic key identifier.
    pub current_spi: u32,
    /// Currently active traffic key and remaining lifetime.
    pub current: TrafficKey,
    /// SPI announced for the subsequent activation.
    pub next_spi: u32,
    /// Remaining KEK lifetime from authenticated policy (seconds).
    pub kek_lifetime: u32,
}
/// One bounded registration transaction. On protocol error discard and start
/// with fresh randomness. Transport retransmission reuses the pending datagram.
pub struct Initiator {
    stage: u8,
    cookies: [u8; 16],
    secret: [u8; 32],
    gx: [u8; 256],
    ni: [u8; 32],
    pn: [u8; 32],
    nr: heapless::Vec<u8, 256>,
    mid: [u8; 4],
    iv: [u8; 16],
    auth: [u8; 32],
    enc: [u8; 32],
    expected: [u8; 32],
    group: heapless::Vec<u8, 192>,
    policy: heapless::Vec<u8, 1024>,
    authenticated_until: u64,
    pin: [u8; 32],
    public: heapless::Vec<u8, 65>,
    subject: heapless::Vec<u8, 192>,
}
type CenterVerifier<'a> = dyn Fn(&[u8], &[u8]) -> Result<([u8; 65], u64), Refused> + 'a;
struct Plaintext(Datagram);
impl Drop for Plaintext {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}
impl Drop for Initiator {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.auth.zeroize();
        self.enc.zeroize();
        self.expected.zeroize();
    }
}
fn power(base: U2048, x: &[u8; 32]) -> [u8; 256] {
    type R = ConstMontyForm<Modp14, { U2048::LIMBS }>;
    let encoded = R::new(&base)
        .pow(&U256::from_be_slice(x))
        .retrieve()
        .to_be_bytes();
    let mut result = [0; 256];
    result.copy_from_slice(encoded.as_ref());
    result
}
// DOI, situation, one proposal, one transform, seven basic attributes.
const OFFER: [u8; 52] = [
    0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 44, 1, 1, 0, 1, 0, 0, 0, 36, 1, 1, 0, 0, 128, 1, 0, 7, 128,
    14, 1, 0, 128, 2, 0, 4, 128, 3, 0, 9, 128, 4, 0, 14, 128, 11, 0, 1, 128, 12, 0, 120,
];

impl Initiator {
    /// Start with 108 fresh unpredictable octets (cookie, exponent, two nonces and message ID).
    /// # Errors
    /// Rejects unusable randomness, credentials or oversized group/subject.
    pub fn start(
        random: &[u8; 108],
        id: &Identity<'_>,
        group: &[u8],
        out: &mut Datagram,
    ) -> Result<Self, Refused> {
        let mut cookies = [0; 16];
        cookies[..8].copy_from_slice(&random[..8]);
        let secret = array(&random[8..40])?;
        let mid = array(&random[104..])?;
        if cookies[..8] == [0; 8] || secret == [0; 32] || mid == [0; 4] || group.is_empty() {
            return Err(Refused);
        }
        let s = Self {
            stage: 1,
            cookies,
            secret,
            gx: power(U2048::from_u8(2), &secret),
            ni: array(&random[40..72])?,
            pn: array(&random[72..104])?,
            mid,
            nr: heapless::Vec::new(),
            iv: [0; 16],
            auth: [0; 32],
            enc: [0; 32],
            expected: [0; 32],
            policy: heapless::Vec::new(),
            group: bounded(group)?,
            authenticated_until: 0,
            pin: *id.center_pin,
            public: bounded(id.center_public)?,
            subject: bounded(id.center_subject)?,
        };
        message(out, &s.cookies, 2, [0; 4], &[(1, &OFFER)], None)?;
        Ok(s)
    }
    fn sign_member(
        &mut self,
        mut p: Chain<'_>,
        id: &Identity<'_>,
        out: &mut Datagram,
    ) -> Result<(), Refused> {
        let gy: &[u8; 256] = p.take(4)?.try_into().map_err(|_| Refused)?;
        let nonce = p.take(10)?;
        p.end()?;
        let base = U2048::from_be_slice(gy);
        if !(8..=256).contains(&nonce.len())
            || base <= U2048::ONE
            || base >= Modp14::PARAMS.modulus().wrapping_sub(&U2048::ONE)
        {
            return Err(Refused);
        }
        let shared = zeroize::Zeroizing::new(power(base, &self.secret));
        self.secret.zeroize();
        let mut nonces: heapless::Vec<u8, 288> = bounded(&self.ni)?;
        nonces.extend_from_slice(nonce).map_err(|_| Refused)?;
        let master = zeroize::Zeroizing::new(mac(&nonces, &[&shared[..]]));
        let d = zeroize::Zeroizing::new(mac(&master[..], &[&shared[..], &self.cookies, &[0]]));
        self.auth = mac(&master[..], &[&d[..], &shared[..], &self.cookies, &[1]]);
        self.enc = mac(&master[..], &[&self.auth, &shared[..], &self.cookies, &[2]]);
        self.iv.copy_from_slice(
            &Sha256::new()
                .chain_update(self.gx)
                .chain_update(gy)
                .finalize()[..16],
        );
        let idi = identity(9, id.subject)?;
        let idr = identity(9, &self.subject)?;
        self.expected = mac(
            &master[..],
            &[
                gy,
                &self.gx,
                &self.cookies[8..],
                &self.cookies[..8],
                &OFFER,
                &idr,
            ],
        );
        let digest = mac(&master[..], &[&self.gx, gy, &self.cookies, &OFFER, &idi]);
        let sig: Signature = SigningKey::from_slice(id.secret)
            .map_err(|_| Refused)?
            .sign_prehash(&digest)
            .map_err(|_| Refused)?;
        let mut cert: Datagram = bounded(&[4])?;
        cert.extend_from_slice(id.certificate)
            .map_err(|_| Refused)?;
        message(
            out,
            &self.cookies,
            2,
            [0; 4],
            &[(5, &idi), (6, &cert), (9, &sig.to_bytes())],
            Some((&self.enc, &mut self.iv)),
        )?;
        Ok(())
    }
    fn authenticate_center(
        &mut self,
        mut p: Chain<'_>,
        out: &mut Datagram,
        validate: Option<&CenterVerifier<'_>>,
    ) -> Result<(), Refused> {
        if p.take(5)? != identity(9, &self.subject)?.as_slice() {
            return Err(Refused);
        }
        let cert = p.take(6)?.strip_prefix(&[4]).ok_or(Refused)?;
        if let Some(validate) = validate {
            let (public, until) = validate(cert, &self.subject)?;
            self.public = bounded(&public)?;
            self.authenticated_until = until;
        } else if Sha256::digest(cert)[..] != self.pin {
            return Err(Refused);
        }
        let sig = Signature::from_slice(p.take(9)?).map_err(|_| Refused)?;
        p.end()?;
        VerifyingKey::from_sec1_bytes(&self.public)
            .map_err(|_| Refused)?
            .verify_prehash(&self.expected, &sig)
            .map_err(|_| Refused)?;
        self.iv = array(
            &Sha256::new()
                .chain_update(self.iv)
                .chain_update(self.mid)
                .finalize()[..16],
        )?;
        let gid = identity(13, &self.group)?;
        let parts = [(10, &self.pn[..]), (5, &gid[..])];
        let encoded = chain(&parts)?;
        let hash = mac(&self.auth, &[&self.mid, &encoded]);
        message(
            out,
            &self.cookies,
            32,
            self.mid,
            &[(8, &hash), parts[0], parts[1]],
            Some((&self.enc, &mut self.iv)),
        )?;
        Ok(())
    }
    /// Process the next center response. On success transmit `out` or consume the final registration.
    /// # Errors
    /// Rejects malformed messages, stale transcripts, failed authentication and unsupported policies.
    pub fn receive(
        &mut self,
        packet: &[u8],
        id: &Identity<'_>,
        out: &mut Datagram,
    ) -> Result<Option<Registration>, Refused> {
        self.receive_inner(packet, id, out, None)
    }
    /// Authenticate the center certificate using an authorized CA and its current CRL.
    /// Call throughout the transaction with current trusted time and the same CA policy.
    /// # Errors
    /// Rejects uncertified, revoked or unauthorized signers and incorrect transcripts.
    #[cfg(feature = "gdoi-ca")]
    pub fn receive_with_authority(
        &mut self,
        packet: &[u8],
        id: &Identity<'_>,
        out: &mut Datagram,
        authority: &authority::CenterAuthority<'_>,
    ) -> Result<Option<Registration>, Refused> {
        self.receive_verified(packet, id, out, authority.unix_seconds, &|cert, subject| {
            authority.verify(cert, subject)
        })
    }

    /// Authenticate the center through a required intermediate CA and both issuer CRLs.
    /// # Errors
    /// Refuses invalid messages, incomplete paths and stale or revoked credentials.
    #[cfg(feature = "gdoi-ca")]
    pub fn receive_with_intermediate(
        &mut self,
        packet: &[u8],
        id: &Identity<'_>,
        out: &mut Datagram,
        root: &authority::CenterAuthority<'_>,
        issuer: &authority::IntermediateCa<'_>,
    ) -> Result<Option<Registration>, Refused> {
        self.receive_verified(packet, id, out, root.unix_seconds, &|cert, subject| {
            root.verify_path(cert, subject, Some(issuer))
        })
    }
    #[cfg(feature = "gdoi-ca")]
    fn receive_verified(
        &mut self,
        packet: &[u8],
        id: &Identity<'_>,
        out: &mut Datagram,
        now: u64,
        verify: &CenterVerifier<'_>,
    ) -> Result<Option<Registration>, Refused> {
        let mut result = self.receive_inner(packet, id, out, Some(verify))?;
        if let Some(reg) = result.as_mut() {
            let remaining =
                u32::try_from(self.authenticated_until.saturating_sub(now)).unwrap_or(u32::MAX);
            if remaining == 0 {
                return Err(Refused);
            }
            reg.kek_lifetime = reg.kek_lifetime.min(remaining);
            reg.current.lifetime = reg.current.lifetime.min(remaining);
        }
        Ok(result)
    }
    fn receive_inner(
        &mut self,
        packet: &[u8],
        id: &Identity<'_>,
        out: &mut Datagram,
        validate: Option<&CenterVerifier<'_>>,
    ) -> Result<Option<Registration>, Refused> {
        out.clear();
        let stage = core::mem::replace(&mut self.stage, 0);
        let h = packet.get(..28).ok_or(Refused)?;
        let exchange = if stage <= 3 { 2 } else { 32 };
        let mid = if exchange == 2 { [0; 4] } else { self.mid };
        let encrypted = stage >= 3;
        if stage == 0
            || h[..8] != self.cookies[..8]
            || h[8..16] == [0; 8]
            || (stage != 1 && h[..16] != self.cookies)
            || h[17..20] != [16, exchange, u8::from(encrypted)]
            || h[20..24] != mid
            || u32::from_be_bytes(array(&h[24..])?) as usize != packet.len()
        {
            return Err(Refused);
        }
        let mut body = Plaintext(bounded(&packet[28..])?);
        if encrypted {
            decrypt(&self.enc, &mut self.iv, &mut body.0)?;
        }
        let mut p = Chain {
            kind: h[16],
            rest: &body.0,
        };
        match stage {
            1 => {
                if p.take(1)? != OFFER {
                    return Err(Refused);
                }
                p.end()?;
                self.cookies.copy_from_slice(&h[..16]);
                message(
                    out,
                    &self.cookies,
                    2,
                    mid,
                    &[(4, &self.gx), (10, &self.ni)],
                    None,
                )?;
            }
            2 => self.sign_member(p, id, out)?,
            3 => self.authenticate_center(p, out, validate)?,
            4 | 5 => {
                use subtle::ConstantTimeEq;
                let hash = p.take(8)?;
                let rest = if stage == 5 { self.nr.as_slice() } else { &[] };
                if !bool::from(hash.ct_eq(&mac(&self.auth, &[&self.mid, &self.pn, rest, p.rest]))) {
                    return Err(Refused);
                }
                if stage == 4 {
                    let nr = p.take(10)?;
                    if !(8..=256).contains(&nr.len()) {
                        return Err(Refused);
                    }
                    self.nr = bounded(nr)?;
                    self.policy = bounded(p.take(1)?)?;
                    p.end()?;
                    policy(&self.policy, &self.group)?;
                    let ack = mac(&self.auth, &[&self.mid, &self.pn, &self.nr]);
                    message(
                        out,
                        &self.cookies,
                        32,
                        self.mid,
                        &[(8, &ack)],
                        Some((&self.enc, &mut self.iv)),
                    )?;
                } else {
                    let floor = u32::from_be_bytes(array(p.take(18)?)?);
                    let kd = p.take(17)?;
                    p.end()?;
                    let (spi, current, next, life) = policy(&self.policy, &self.group)?;
                    let (iv, kek) = kek_download(kd, &spi)?;
                    let current_key = TrafficKey {
                        key: integrity_key(kd, current)?,
                        lifetime: active_policy(&self.policy, &self.group, current)?,
                    };
                    let push = PushReceiver::new(spi, kek, iv, floor, &self.public)?;
                    out.clear();
                    return Ok(Some(Registration {
                        push,
                        current_spi: current,
                        current: current_key,
                        next_spi: next,
                        kek_lifetime: life,
                    }));
                }
            }
            _ => return Err(Refused),
        }
        self.stage = stage + 1;
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::hazmat::PrehashSigner;

    #[test]
    fn center_leaf_identity_and_transcript_are_all_required() {
        let secret = [7; 32];
        let key = SigningKey::from_slice(&secret).unwrap();
        let public = key.verifying_key().to_sec1_point(false);
        let pin = Sha256::digest(b"trusted leaf").into();
        let id = Identity {
            certificate: b"member",
            subject: b"member DN",
            secret: &secret,
            center_pin: &pin,
            center_public: public.as_bytes(),
            center_subject: b"center DN",
        };
        let digest = [19; 32];
        for (leaf, subject, transcript, success) in [
            (&b"trusted leaf"[..], &b"center DN"[..], digest, true),
            (b"wrong leaf", b"center DN", digest, false),
            (b"trusted leaf", b"other DN", digest, false),
            (b"trusted leaf", b"center DN", [20; 32], false),
        ] {
            let mut out = Datagram::new();
            let mut c = Initiator::start(&[5; 108], &id, b"group", &mut out).unwrap();
            c.stage = 3;
            c.cookies = [1; 16];
            c.expected = digest;
            let signature: Signature = key.sign_prehash(&transcript).unwrap();
            let name = identity(9, subject).unwrap();
            let mut cert: Datagram = bounded(&[4]).unwrap();
            cert.extend_from_slice(leaf).unwrap();
            let mut response = Datagram::new();
            message(
                &mut response,
                &c.cookies,
                2,
                [0; 4],
                &[(5, &name), (6, &cert), (9, &signature.to_bytes())],
                Some((&c.enc, &mut c.iv.clone())),
            )
            .unwrap();
            assert_eq!(c.receive(&response, &id, &mut out).is_ok(), success);
            if !success {
                assert!(out.is_empty());
                assert_eq!(c.stage, 0);
            }
        }
    }
}
