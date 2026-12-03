use super::{Datagram, Refused};
use aes_gcm::aes::{
    Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub(super) fn array<const N: usize>(b: &[u8]) -> Result<[u8; N], Refused> {
    b.try_into().map_err(|_| Refused)
}
pub(super) fn bounded<const N: usize>(b: &[u8]) -> Result<heapless::Vec<u8, N>, Refused> {
    heapless::Vec::from_slice(b).map_err(|_| Refused)
}
pub(super) fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts variable-length keys");
    for p in parts {
        h.update(p);
    }
    h.finalize().into_bytes().into()
}
pub(super) fn identity(kind: u8, data: &[u8]) -> Result<Datagram, Refused> {
    let mut out: Datagram = bounded(&[kind, 0, 0, 0])?;
    add(&mut out, data)?;
    Ok(out)
}
fn add(buf: &mut Datagram, b: &[u8]) -> Result<(), Refused> {
    buf.extend_from_slice(b).map_err(|_| Refused)
}
pub(super) fn chain(parts: &[(u8, &[u8])]) -> Result<Datagram, Refused> {
    let mut out = Datagram::new();
    for (i, (_, b)) in parts.iter().enumerate() {
        add(&mut out, &[parts.get(i + 1).map_or(0, |p| p.0), 0])?;
        let n = u16::try_from(b.len())
            .ok()
            .and_then(|v| v.checked_add(4))
            .ok_or(Refused)?;
        add(&mut out, &n.to_be_bytes())?;
        add(&mut out, b)?;
    }
    Ok(out)
}
pub(super) struct Chain<'a> {
    pub kind: u8,
    pub rest: &'a [u8],
}
impl<'a> Chain<'a> {
    pub fn take(&mut self, kind: u8) -> Result<&'a [u8], Refused> {
        let h = self.rest.get(..4).ok_or(Refused)?;
        if self.kind != kind || h[1] != 0 || kind == 0 {
            return Err(Refused);
        }
        let n = usize::from(u16::from_be_bytes([h[2], h[3]]));
        let b = self.rest.get(4..n).ok_or(Refused)?;
        self.kind = h[0];
        self.rest = &self.rest[n..];
        Ok(b)
    }
    pub fn end(self) -> Result<(), Refused> {
        if self.kind == 0 && self.rest.is_empty() {
            Ok(())
        } else {
            Err(Refused)
        }
    }
}
pub(super) fn message(
    out: &mut Datagram,
    cookies: &[u8; 16],
    exchange: u8,
    mid: [u8; 4],
    parts: &[(u8, &[u8])],
    crypto: Option<(&[u8; 32], &mut [u8; 16])>,
) -> Result<(), Refused> {
    let mut b = chain(parts)?;
    let flags = u8::from(crypto.is_some());
    if let Some((key, iv)) = crypto {
        let pad = 16 - b.len() % 16;
        b.resize(b.len() + pad, u8::try_from(pad).map_err(|_| Refused)?)
            .map_err(|_| Refused)?;
        let aes = Aes256::new(key.into());
        for block in b.as_mut_slice().as_chunks_mut::<16>().0 {
            for (v, m) in block.iter_mut().zip(*iv) {
                *v ^= m;
            }
            aes.encrypt_block((&mut *block).into());
            *iv = *block;
        }
    }
    out.clear();
    add(out, cookies)?;
    add(out, &[parts[0].0, 16, exchange, flags])?;
    add(out, &mid)?;
    add(
        out,
        &u32::try_from(28 + b.len())
            .map_err(|_| Refused)?
            .to_be_bytes(),
    )?;
    add(out, &b)
}
pub(super) fn decrypt(key: &[u8; 32], iv: &mut [u8; 16], b: &mut Datagram) -> Result<(), Refused> {
    if b.is_empty() || !b.len().is_multiple_of(16) {
        return Err(Refused);
    }
    let aes = Aes256::new(key.into());
    for block in b.as_mut_slice().as_chunks_mut::<16>().0 {
        let next = *block;
        aes.decrypt_block((&mut *block).into());
        for (v, m) in block.iter_mut().zip(*iv) {
            *v ^= m;
        }
        *iv = next;
    }
    let pad = usize::from(*b.last().ok_or(Refused)?);
    if !(1..=16).contains(&pad) || !b[b.len() - pad..].iter().all(|v| usize::from(*v) == pad) {
        return Err(Refused);
    }
    b.truncate(b.len() - pad);
    Ok(())
}
pub(super) fn policy(sa: &[u8], group: &[u8]) -> Result<([u8; 16], u32, u32, u32), Refused> {
    let b = sa
        .strip_prefix(&[0, 0, 0, 2, 0, 0, 0, 0, 0, 15, 0, 0])
        .ok_or(Refused)?;
    let mut chain = Chain { kind: 15, rest: b };
    let kek = chain.take(15)?;
    if kek.len() != 65
        || kek[..17] != [17, 1, 0, 0, 4, 0, 0, 0, 0, 1, 0, 0, 4, 0, 0, 0, 0]
        || kek[33..49] != [0, 0, 0, 0, 128, 2, 0, 3, 128, 3, 1, 0, 0, 4, 0, 4]
        || kek[53..] != [128, 5, 0, 3, 128, 6, 0, 4, 128, 7, 1, 0]
    {
        return Err(Refused);
    }
    let life = u32::from_be_bytes(array(&kek[49..53])?);
    let mut current = 0;
    let mut next = 0;
    while chain.kind == 16 {
        let tek = chain
            .take(16)?
            .strip_prefix(&[3])
            .and_then(|b| b.strip_prefix(group))
            .ok_or(Refused)?;
        if tek.len() != 24
            || tek[4..8] != [0, 2, 0, 1]
            || tek[12..16] != [0, 1, 0, 4]
            || tek[20..22] != [128, 2]
            || u16::from_be_bytes(array(&tek[22..])?) > 100
        {
            return Err(Refused);
        }
        let spi = u32::from_be_bytes(array(&tek[..4])?);
        let delay = u32::from_be_bytes(array(&tek[16..20])?);
        if spi == 0 || delay >= u32::from_be_bytes(array(&tek[8..12])?) {
            return Err(Refused);
        }
        let slot = if delay == 0 { &mut current } else { &mut next };
        if *slot != 0 {
            return Err(Refused);
        }
        *slot = spi;
    }
    chain.end()?;
    if current == 0 || next == 0 || current == next || life == 0 {
        return Err(Refused);
    }
    Ok((array(&kek[17..33])?, current, next, life))
}
pub(super) fn kek_download(kd: &[u8], spi: &[u8; 16]) -> Result<([u8; 16], [u8; 32]), Refused> {
    let hdr = kd.get(..4).ok_or(Refused)?;
    let mut rest = &kd[4..];
    let mut found = None;
    for _ in 0..u16::from_be_bytes(array(&hdr[..2])?) {
        let h = rest.get(..4).ok_or(Refused)?;
        let n = usize::from(u16::from_be_bytes(array(&h[2..])?));
        let body = rest.get(4..n).ok_or(Refused)?;
        if h[0] == 2 {
            if body.len() != 69
                || body[0] != 16
                || body[1..17] != *spi
                || body[17..21] != [0, 1, 0, 48]
                || found.is_some()
            {
                return Err(Refused);
            }
            found = Some((array(&body[21..37])?, array(&body[37..])?));
        }
        rest = &rest[n..];
    }
    if !rest.is_empty() {
        return Err(Refused);
    }
    found.ok_or(Refused)
}
