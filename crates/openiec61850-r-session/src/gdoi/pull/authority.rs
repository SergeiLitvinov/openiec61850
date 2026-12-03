//! Certificate authority profiles for an IKE signing center; inputs and DER decoding are borrowed.
use super::Refused;
use core::time::Duration;
use der::{
    Decode, Reader, SliceReader, Tag, Tagged,
    asn1::{AnyRef, BitStringRef, GeneralizedTime, UtcTime},
};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    UnixTime, alg_id,
};
use webpki::{
    BorrowedCertRevocationList, EndEntityCert, ExpirationPolicy, KeyUsage,
    RevocationOptionsBuilder, anchor_from_trusted_cert,
};

#[derive(Debug)]
struct P256;
impl SignatureVerificationAlgorithm for P256 {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
    fn verify_signature(
        &self,
        key: &[u8],
        msg: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        VerifyingKey::from_sec1_bytes(key)
            .map_err(|_| InvalidSignature)?
            .verify(
                msg,
                &Signature::from_der(signature).map_err(|_| InvalidSignature)?,
            )
            .map_err(|_| InvalidSignature)
    }
}

/// The caller supplies the trusted issuing CA, latest full issuer CRL and trusted UTC.
/// Persist the accepted CRL generation outside the session when updating the trust store.
pub struct CenterAuthority<'a> {
    /// Trusted issuing CA certificate in DER.
    pub ca: &'a [u8],
    /// Current signed CRL in DER, including nextUpdate.
    pub crl: &'a [u8],
    /// Trusted seconds since the Unix epoch at verification.
    pub unix_seconds: u64,
}
fn reader(b: &[u8]) -> Result<SliceReader<'_>, Refused> {
    SliceReader::new(b).map_err(|_| Refused)
}
fn item<'a>(r: &mut SliceReader<'a>) -> Result<AnyRef<'a>, Refused> {
    r.decode().map_err(|_| Refused)
}
fn seq(b: &[u8]) -> Result<SliceReader<'_>, Refused> {
    let a = AnyRef::from_der(b).map_err(|_| Refused)?;
    if a.tag() != Tag::Sequence {
        return Err(Refused);
    }
    reader(a.value())
}
fn tbs(b: &[u8]) -> Result<SliceReader<'_>, Refused> {
    let mut outer = seq(b)?;
    let a = item(&mut outer)?;
    if a.tag() != Tag::Sequence {
        return Err(Refused);
    }
    reader(a.value())
}
fn utc(a: AnyRef<'_>) -> Result<u64, Refused> {
    match a.tag() {
        Tag::UtcTime => Ok(a
            .decode_as::<UtcTime>()
            .map_err(|_| Refused)?
            .to_unix_duration()
            .as_secs()),
        Tag::GeneralizedTime => Ok(a
            .decode_as::<GeneralizedTime>()
            .map_err(|_| Refused)?
            .to_unix_duration()
            .as_secs()),
        _ => Err(Refused),
    }
}
fn signing_usage(cert: &[u8]) -> Result<u64, Refused> {
    // webpki checks the path and EKU. The IKE profile also requires digitalSignature.
    let mut r = tbs(cert)?;
    for _ in 0..4 {
        item(&mut r)?;
    } // v3 version, serial, algorithm, issuer
    let mut validity = reader(item(&mut r)?.value())?;
    item(&mut validity)?;
    let until = utc(item(&mut validity)?)?;
    item(&mut r)?;
    item(&mut r)?; // subject, SPKI
    while !r.is_finished() {
        let ext = item(&mut r)?;
        if ext.tag().octet() != 0xa3 {
            continue;
        }
        let mut exts = seq(ext.value())?;
        while !exts.is_finished() {
            let mut fields = reader(item(&mut exts)?.value())?;
            if item(&mut fields)?.value() != [0x55, 0x1d, 0x0f] {
                continue;
            }
            let mut value = item(&mut fields)?;
            if value.tag() == Tag::Boolean {
                value = item(&mut fields)?;
            }
            let bits = BitStringRef::from_der(value.value()).map_err(|_| Refused)?;
            if bits.raw_bytes().first().is_some_and(|v| v & 0x80 != 0) {
                return Ok(until);
            }
            return Err(Refused);
        }
    }
    Err(Refused)
}
/// Intermediate issuing certificate and its current full CRL, both in DER.
pub struct IntermediateCa<'a> {
    /// Intermediate CA certificate.
    pub certificate: &'a [u8],
    /// Current full CRL for center signing certificates.
    pub crl: &'a [u8],
}

fn crl_end(crl: &[u8], now: u64) -> Result<u64, Refused> {
    let mut list = tbs(crl)?;
    for _ in 0..3 {
        item(&mut list)?;
    }
    if utc(item(&mut list)?)? > now {
        return Err(Refused);
    }
    let until = utc(item(&mut list)?)?;
    if until <= now {
        return Err(Refused);
    }
    Ok(until)
}
impl CenterAuthority<'_> {
    pub(super) fn verify(&self, cert: &[u8], subject: &[u8]) -> Result<([u8; 65], u64), Refused> {
        self.verify_path(cert, subject, None)
    }
    pub(super) fn verify_path(
        &self,
        cert: &[u8],
        subject: &[u8],
        intermediate: Option<&IntermediateCa<'_>>,
    ) -> Result<([u8; 65], u64), Refused> {
        let ca = CertificateDer::from(self.ca);
        let leaf = CertificateDer::from(cert);
        let parsed = EndEntityCert::try_from(&leaf).map_err(|_| Refused)?;
        let mut name = seq(subject)?;
        if parsed.subject() != name.read_slice(name.remaining_len()).map_err(|_| Refused)? {
            return Err(Refused);
        }
        let crl = BorrowedCertRevocationList::from_der(self.crl)
            .map_err(|_| Refused)?
            .into();
        let mut until = signing_usage(cert)?.min(crl_end(self.crl, self.unix_seconds)?);
        let issuer_crl;
        let chain;
        let crls;
        let direct = [&crl];
        let (chain, crls): (&[CertificateDer<'_>], &[_]) = if let Some(issuer) = intermediate {
            let mut fields = tbs(issuer.certificate)?;
            for _ in 0..4 {
                item(&mut fields)?;
            }
            let mut validity = reader(item(&mut fields)?.value())?;
            item(&mut validity)?;
            until = until
                .min(utc(item(&mut validity)?)?)
                .min(crl_end(issuer.crl, self.unix_seconds)?);
            issuer_crl = BorrowedCertRevocationList::from_der(issuer.crl)
                .map_err(|_| Refused)?
                .into();
            chain = [CertificateDer::from(issuer.certificate)];
            crls = [&crl, &issuer_crl];
            (&chain, &crls)
        } else {
            (&[], &direct)
        };
        let rev = RevocationOptionsBuilder::new(crls)
            .map_err(|_| Refused)?
            .with_expiration_policy(ExpirationPolicy::Enforce)
            .build();
        let anchors = [anchor_from_trusted_cert(&ca).map_err(|_| Refused)?];
        let path = parsed
            .verify_for_usage(
                &[&P256],
                &anchors,
                chain,
                UnixTime::since_unix_epoch(Duration::from_secs(self.unix_seconds)),
                KeyUsage::required_if_present(&[43, 6, 1, 5, 5, 7, 3, 17]),
                Some(rev),
                None,
            )
            .map_err(|_| Refused)?;
        if path.intermediate_certificates().count() != chain.len() || until <= self.unix_seconds {
            return Err(Refused);
        }
        let public = signer_key(&leaf)?;
        Ok((public, until))
    }
}

fn signer_key(cert: &CertificateDer<'_>) -> Result<[u8; 65], Refused> {
    // Borrow the verified leaf SPKI contents, including its curve identifier.
    let fields = anchor_from_trusted_cert(cert).map_err(|_| Refused)?;
    let mut spki = reader(fields.subject_public_key_info.as_ref())?;
    if item(&mut spki)?.value() != alg_id::ECDSA_P256.as_ref() {
        return Err(Refused);
    }
    let point: BitStringRef = spki.decode().map_err(|_| Refused)?;
    let public = point
        .as_bytes()
        .and_then(|v| v.try_into().ok())
        .ok_or(Refused)?;
    Ok(public)
}

fn crl_number(data: &[u8]) -> Result<[u8; 20], Refused> {
    let mut r = tbs(data)?;
    for _ in 0..5 {
        item(&mut r)?;
    } // version, algorithm, issuer, thisUpdate, nextUpdate
    let mut ext = item(&mut r)?;
    if ext.tag() == Tag::Sequence {
        ext = item(&mut r)?;
    } // revoked entries
    if ext.tag().octet() != 0xa0 || !r.is_finished() {
        return Err(Refused);
    }
    let mut extensions = seq(ext.value())?;
    let mut number = None;
    while !extensions.is_finished() {
        let mut fields = reader(item(&mut extensions)?.value())?;
        let oid = item(&mut fields)?;
        // The hot-update profile accepts complete issuer-wide lists.
        if oid.value() == [0x55, 0x1d, 0x1c] {
            return Err(Refused);
        }
        if oid.value() != [0x55, 0x1d, 0x14] {
            continue;
        }
        let mut value = item(&mut fields)?;
        if value.tag() == Tag::Boolean {
            value = item(&mut fields)?;
        }
        let n = der::asn1::UintRef::from_der(value.value()).map_err(|_| Refused)?;
        let mut bytes = [0; 20];
        let start = 20usize.checked_sub(n.as_bytes().len()).ok_or(Refused)?;
        bytes[start..].copy_from_slice(n.as_bytes());
        if number.replace(bytes).is_some() {
            return Err(Refused);
        }
    }
    number.ok_or(Refused)
}
impl CenterAuthority<'_> {
    /// Check a newer, issuer-wide, signed CRL before replacing the current list.
    /// The current list is trusted state. Persist the replacement atomically with
    /// its generation before acknowledging an update that must survive power loss.
    /// # Errors
    /// Refuses wrong issuer, invalid dates/signature, changed scope and non-advancing numbers.
    pub fn check_replacement(&self, candidate: &[u8]) -> Result<(), Refused> {
        let crl = BorrowedCertRevocationList::from_der(candidate).map_err(|_| Refused)?;
        for entry in &crl {
            entry.map_err(|_| Refused)?;
        }
        let mut outer = seq(candidate)?;
        let signed = outer.tlv_bytes().map_err(|_| Refused)?;
        if item(&mut outer)?.value() != alg_id::ECDSA_SHA256.as_ref() {
            return Err(Refused);
        }
        let sig: BitStringRef = outer.decode().map_err(|_| Refused)?;
        let ca = CertificateDer::from(self.ca);
        P256.verify_signature(&signer_key(&ca)?, signed, sig.as_bytes().ok_or(Refused)?)
            .map_err(|_| Refused)?;
        let mut r = seq(signed)?;
        item(&mut r)?;
        item(&mut r)?;
        if item(&mut r)?.value()
            != anchor_from_trusted_cert(&ca)
                .map_err(|_| Refused)?
                .subject
                .as_ref()
            || utc(item(&mut r)?)? > self.unix_seconds
            || utc(item(&mut r)?)? <= self.unix_seconds
            || crl_number(candidate)? <= crl_number(self.crl)?
        {
            return Err(Refused);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer,
        IsCa, KeyPair, KeyUsagePurpose, date_time_ymd,
    };
    fn issuer() -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = std::vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }
    #[test]
    #[allow(
        clippy::cast_sign_loss,
        clippy::too_many_lines,
        reason = "Keep the ordered steps together. Nonnegative fixture or field"
    )]
    fn intermediate_requires_both_current_lists_and_both_signatures() {
        let root = issuer();
        let mut issuing = CertificateParams::default();
        issuing
            .distinguished_name
            .push(rcgen::DnType::CommonName, "issuing CA");
        issuing.serial_number = Some(41u64.into());
        issuing.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        issuing.key_usages = std::vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        issuing.not_after = date_time_ymd(2026, 12, 1);
        let ca = CertifiedIssuer::signed_by(issuing, KeyPair::generate().unwrap(), &root).unwrap();
        let list = |issuer: &CertifiedIssuer<'_, KeyPair>, serial: Option<u64>| {
            CertificateRevocationListParams {
                this_update: date_time_ymd(2026, 1, 1),
                next_update: date_time_ymd(2027, 1, 1),
                crl_number: 1u64.into(),
                issuing_distribution_point: None,
                revoked_certs: serial
                    .into_iter()
                    .map(|n| rcgen::RevokedCertParams {
                        serial_number: n.into(),
                        revocation_time: date_time_ymd(2026, 1, 1),
                        reason_code: None,
                        invalidity_date: None,
                    })
                    .collect(),
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(issuer)
            .unwrap()
        };
        let root_list = list(&root, None);
        let ca_list = list(&ca, None);
        let root_authority = CenterAuthority {
            ca: root.der(),
            crl: root_list.der(),
            unix_seconds: 1_780_000_000,
        };
        let intermediate = IntermediateCa {
            certificate: ca.der(),
            crl: ca_list.der(),
        };
        let mut leaf = CertificateParams::default();
        leaf.serial_number = Some(42u64.into());
        leaf.key_usages = std::vec![KeyUsagePurpose::DigitalSignature];
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "center");
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.not_after = date_time_ymd(2028, 1, 1);
        let key = KeyPair::generate().unwrap();
        let cert = leaf.signed_by(&key, &ca).unwrap();
        let parsed = EndEntityCert::try_from(cert.der()).unwrap();
        let mut name = std::vec![0x30, u8::try_from(parsed.subject().len()).unwrap()];
        name.extend_from_slice(parsed.subject());
        let verify = |auth: &CenterAuthority<'_>, iss: &IntermediateCa<'_>| {
            auth.verify_path(cert.der(), &name, Some(iss))
        };
        assert_eq!(
            verify(&root_authority, &intermediate).unwrap().1,
            date_time_ymd(2026, 12, 1).unix_timestamp() as u64
        );
        let unrelated = issuer();
        assert!(
            verify(
                &CenterAuthority {
                    ca: unrelated.der(),
                    ..root_authority
                },
                &intermediate
            )
            .is_err()
        );
        assert!(
            verify(
                &root_authority,
                &IntermediateCa {
                    crl: root_list.der(),
                    ..intermediate
                }
            )
            .is_err()
        );
        assert!(
            verify(
                &CenterAuthority {
                    unix_seconds: 1_800_000_000,
                    ..root_authority
                },
                &intermediate
            )
            .is_err()
        );
        let revoked_ca = list(&root, Some(41));
        assert!(
            verify(
                &CenterAuthority {
                    crl: revoked_ca.der(),
                    ..root_authority
                },
                &intermediate
            )
            .is_err()
        );
        let revoked_leaf = list(&ca, Some(42));
        assert!(
            verify(
                &root_authority,
                &IntermediateCa {
                    crl: revoked_leaf.der(),
                    ..intermediate
                }
            )
            .is_err()
        );
        let direct = leaf.signed_by(&key, &root).unwrap();
        assert!(
            root_authority
                .verify_path(direct.der(), &name, Some(&intermediate))
                .is_err()
        );
    }
    #[test]
    fn only_current_issuer_lists_and_authorized_signers_are_accepted() {
        let ca = issuer();
        let other = issuer();
        let make_list = |ca: &CertifiedIssuer<'_, KeyPair>, number: u64| {
            CertificateRevocationListParams {
                this_update: date_time_ymd(2026, 1, 1),
                next_update: date_time_ymd(2027, 1, 1),
                crl_number: number.into(),
                issuing_distribution_point: None,
                revoked_certs: std::vec![],
                key_identifier_method: rcgen::KeyIdMethod::Sha256,
            }
            .signed_by(ca)
            .unwrap()
        };
        let current = make_list(&ca, 3);
        let next = make_list(&ca, 4);
        let authority = CenterAuthority {
            ca: ca.der(),
            crl: current.der(),
            unix_seconds: 1_780_000_000,
        };
        let mut leaf = CertificateParams::default();
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "center");
        leaf.not_before = date_time_ymd(2025, 1, 1);
        leaf.not_after = date_time_ymd(2028, 1, 1);
        leaf.key_usages = std::vec![KeyUsagePurpose::DigitalSignature];
        let cert = leaf.signed_by(&KeyPair::generate().unwrap(), &ca).unwrap();
        let parsed = EndEntityCert::try_from(cert.der()).unwrap();
        let mut name = std::vec![0x30, u8::try_from(parsed.subject().len()).unwrap()];
        name.extend_from_slice(parsed.subject());
        assert!(authority.verify(cert.der(), &name).is_ok());
        assert!(authority.verify(cert.der(), &[0x30, 0]).is_err());
        assert!(
            CenterAuthority {
                unix_seconds: 1_750_000_000,
                ..authority
            }
            .verify(cert.der(), &name)
            .is_err()
        );
        assert!(
            CenterAuthority {
                unix_seconds: 1_810_000_000,
                ..authority
            }
            .verify(cert.der(), &name)
            .is_err()
        );
        assert!(authority.check_replacement(next.der()).is_ok());
        let wrong = make_list(&other, 5);
        assert!(authority.check_replacement(wrong.der()).is_err());
        assert!(authority.check_replacement(current.der()).is_err());
        let mut tampered = next.der().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(authority.check_replacement(&tampered).is_err());
        leaf.key_usages = std::vec![KeyUsagePurpose::KeyAgreement];
        let wrong_usage = leaf.signed_by(&KeyPair::generate().unwrap(), &ca).unwrap();
        assert!(authority.verify(wrong_usage.der(), &name).is_err());
    }
}
