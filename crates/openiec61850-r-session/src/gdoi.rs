//! Receive-side GROUPKEY-PUSH framing and rekey sequence tracking (RFC 6407 §§3–4).
//! The optional gdoi-p256 feature verifies signed updates for enrolled HMAC traffic keys.

/// Rejection during framing or authenticated sequence tracking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushError {
    /// Datagram size disagrees with the header or leaves no encrypted body.
    Length,
    /// The header fields do not identify an encrypted v1.0 GROUPKEY-PUSH.
    Header,
    /// Cookie pair differs from the installed Rekey SA.
    UnknownAssociation,
    /// Sequence is at or below the accepted floor.
    StaleSequence,
}

/// Borrowed, unauthenticated outer envelope of a single UDP datagram.
pub struct PushEnvelope<'a> {
    spi: &'a [u8; 16],
    first_payload: u8,
    ciphertext: &'a [u8],
}

impl<'a> PushEnvelope<'a> {
    /// Split one complete UDP payload into routing metadata and ciphertext.
    ///
    /// # Errors
    /// Returns a framing error for an invalid length or unsupported header.
    pub fn parse(packet: &'a [u8]) -> Result<Self, PushError> {
        let (header, ciphertext) = packet.split_at_checked(28).ok_or(PushError::Length)?;
        let declared =
            u32::from_be_bytes(header[24..28].try_into().map_err(|_| PushError::Length)?);
        if ciphertext.is_empty() || usize::try_from(declared) != Ok(packet.len()) {
            return Err(PushError::Length);
        }
        // ISAKMP v1.0, GROUPKEY-PUSH, encryption flag alone, zero Message ID.
        if header[16] == 0 || header[17..24] != [0x10, 33, 1, 0, 0, 0, 0] {
            return Err(PushError::Header);
        }
        Ok(Self {
            spi: header[..16].try_into().map_err(|_| PushError::Length)?,
            first_payload: header[16],
            ciphertext,
        })
    }

    /// Both ISAKMP cookies in wire order, used to select the Rekey SA.
    pub fn rekey_spi(&self) -> &[u8; 16] {
        self.spi
    }
    /// Outer header's next-payload identifier.
    pub fn first_payload(&self) -> u8 {
        self.first_payload
    }
    /// Encrypted bytes following the ISAKMP header.
    pub fn ciphertext(&self) -> &'a [u8] {
        self.ciphertext
    }
}

/// Sequence floor for one caller-installed Rekey SA. Keep it across repeated
/// registrations with the same KEK. Install a fresh instance only for a new SA.
pub struct RekeySequence {
    spi: [u8; 16],
    floor: u32,
}

impl RekeySequence {
    /// Initialize from the KEK SPI and sequence of an authenticated registration.
    pub fn from_authenticated_pull(spi: [u8; 16], floor: u32) -> Self {
        Self { spi, floor }
    }

    /// Reconcile an authenticated PULL for this SA after offline operation.
    ///
    /// # Errors
    /// Returns `UnknownAssociation` if the registration identifies a different KEK.
    pub fn reconcile_pull(&mut self, spi: &[u8; 16], floor: u32) -> Result<(), PushError> {
        self.check_spi(spi)?;
        self.floor = self.floor.max(floor);
        Ok(())
    }

    /// Call after verifying the PUSH signature and policy, before applying
    /// its keys. Duplicates are discarded. Wraparound requires a fresh Rekey SA.
    ///
    /// # Errors
    /// Rejects a foreign association or a sequence at or below the current floor.
    pub fn accept_authenticated_push(&mut self, spi: &[u8; 16], seq: u32) -> Result<(), PushError> {
        self.check_spi(spi)?;
        if seq <= self.floor {
            return Err(PushError::StaleSequence);
        }
        self.floor = seq;
        Ok(())
    }
    fn check_spi(&self, spi: &[u8; 16]) -> Result<(), PushError> {
        if spi != &self.spi {
            return Err(PushError::UnknownAssociation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_truncation_trailing_bytes_and_wrong_header_fields() {
        let mut packet = [0; 30];
        packet[16..20].copy_from_slice(&[18, 16, 33, 1]);
        packet[27] = 29;
        let good = PushEnvelope::parse(&packet[..29]).unwrap();
        assert_eq!(good.first_payload(), 18);
        assert_eq!(good.ciphertext(), &[0]);
        for n in (0..29).chain([30]) {
            assert!(PushEnvelope::parse(&packet[..n]).is_err());
        }
        for index in 16..24 {
            let mut bad = packet;
            bad[index] = if index == 16 { 0 } else { bad[index] ^ 2 };
            assert!(matches!(
                PushEnvelope::parse(&bad[..29]),
                Err(PushError::Header)
            ));
        }
    }

    #[test]
    fn late_pull_cannot_reopen_sequence_and_foreign_spi_cannot_advance_it() {
        let spi = [1; 16];
        let mut state = RekeySequence::from_authenticated_pull(spi, 0);
        state.accept_authenticated_push(&spi, 1).unwrap();
        state.reconcile_pull(&spi, 0).unwrap();
        assert_eq!(
            state.accept_authenticated_push(&spi, 1),
            Err(PushError::StaleSequence)
        );
        assert_eq!(
            state.reconcile_pull(&[2; 16], u32::MAX),
            Err(PushError::UnknownAssociation)
        );
        state.accept_authenticated_push(&spi, 2).unwrap();
        state.reconcile_pull(&spi, u32::MAX).unwrap();
        assert_eq!(
            state.accept_authenticated_push(&spi, 0),
            Err(PushError::StaleSequence)
        );
    }
}

#[cfg(feature = "gdoi-p256")]
pub mod signed;

#[cfg(feature = "gdoi-pull")]
pub mod pull;
