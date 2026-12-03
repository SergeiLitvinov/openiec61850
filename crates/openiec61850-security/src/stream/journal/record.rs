//! Version 1 application records. The carrier provides message boundaries and access control.
use super::{
    BorrowedJournalCursor, BorrowedLogHistorySnapshot, ByteStream, ConstantTimeEq, Digest,
    LogHistoryCaptureError, LogHistoryObservation, LogHistoryProfile, MonotonicClock, ObjectName,
    PendingJournalObservation, RustlsSession, Sha256, TlsRequiredStream, profile_code,
};

fn take<'a, const N: usize>(input: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (value, rest) = input.split_first_chunk()?;
    *input = rest;
    Some(value)
}

/// Exact byte length of a version 1 authenticated journal response.
pub const JOURNAL_REPLY_BYTES: usize = 66;

/// Borrowed selectors from an evidence request. Authorize these on the associated
/// MMS connection before observing the store or disclosing any coordinates.
pub struct JournalEvidenceQuery<'a> {
    /// Fresh client challenge.
    pub challenge: &'a [u8; 32],
    /// Requested position contract.
    pub profile: LogHistoryProfile,
    /// Expected history epoch.
    pub history: &'a [u8],
    /// Requested VMD or domain journal.
    pub journal: ObjectName<'a>,
    /// Both components of the requested cursor.
    pub cursor: BorrowedJournalCursor<'a>,
}

impl<'a> JournalEvidenceQuery<'a> {
    /// Decode exactly one bounded request without allocating. The caller limits the
    /// size of the complete record before buffering it.
    pub fn decode(mut input: &'a [u8]) -> Option<Self> {
        fn field<'b>(input: &mut &'b [u8]) -> Option<&'b [u8]> {
            let count = u16::from_be_bytes(*take(input)?) as usize;
            input.split_off(..count)
        }
        let [version, profile, scope] = *take(&mut input)?;
        if version != 1 {
            return None;
        }
        let profile = match profile {
            1 => LogHistoryProfile::AppendOnlyRetainedAnchor,
            2 => LogHistoryProfile::AppendOnlyDenseRetainedAnchor,
            3 => LogHistoryProfile::AppendOnlyReverseRetainedAnchor,
            _ => return None,
        };
        let challenge = take(&mut input)?;
        let history = field(&mut input)?;
        let journal = match scope {
            0 => ObjectName::VmdSpecific(field(&mut input)?),
            1 => ObjectName::DomainSpecific {
                domain_id: field(&mut input)?,
                item_id: field(&mut input)?,
            },
            _ => return None,
        };
        let cursor = BorrowedJournalCursor {
            time: field(&mut input)?,
            entry_id: field(&mut input)?,
        };
        if !input.is_empty() || history.is_empty() || cursor.entry_id.is_empty() {
            return None;
        }
        openiec61850_mms::iec_values::MmsBinaryTime::from_octets(cursor.time).ok()?;
        Some(Self {
            challenge,
            profile,
            history,
            journal,
            cursor,
        })
    }
}

impl<S: ByteStream, C: MonotonicClock> PendingJournalObservation<'_, S, C> {
    /// Write one request, returning its exact bytes. An oversized field or short buffer
    /// returns None before writing. Each variable-length field has a 16-bit length.
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Bounded field or fixture width"
    )]
    pub fn encode_request<'b>(&self, output: &'b mut [u8]) -> Option<&'b [u8]> {
        let (scope, domain, item) = match self.journal {
            ObjectName::VmdSpecific(item) => (0, None, item),
            ObjectName::DomainSpecific { domain_id, item_id } => (1, Some(domain_id), item_id),
            ObjectName::AssociationSpecific(_) => return None,
        };
        let fields = [
            Some(self.history),
            domain,
            Some(item),
            Some(self.cursor.time),
            Some(self.cursor.entry_id),
        ];
        let profile = profile_code(self.profile)?;
        let mut size = 35;
        for field in fields.into_iter().flatten() {
            size += 2 + usize::from(u16::try_from(field.len()).ok()?);
        }
        let record = output.get_mut(..size)?;
        record[..3].copy_from_slice(&[1, profile, scope]);
        record[3..35].copy_from_slice(&self.challenge);
        let mut offset = 35;
        for field in fields.into_iter().flatten() {
            record[offset..offset + 2].copy_from_slice(&(field.len() as u16).to_be_bytes());
            offset += 2;
            record[offset..offset + field.len()].copy_from_slice(field);
            offset += field.len();
        }
        Some(record)
    }

    /// Bind the encoded request to both the original MMS session and the protected
    /// evidence carrier. Send the returned tag and bytes together on that carrier.
    /// Both sessions must validate the same peer certificate.
    pub fn routed_request<'b, D: ByteStream, K: MonotonicClock>(
        &self,
        carrier: &TlsRequiredStream<D, RustlsSession, K>,
        output: &'b mut [u8],
    ) -> Option<(&'b [u8], [u8; 32])> {
        let session = self.client.transport()?;
        // Obtain the session-specific route binding before writing into caller storage.
        let binding = session.route_binding(false, carrier)?;
        let bytes = self.encode_request(output)?;
        let tag = session.route_tag(false, &binding, bytes)?;
        Some((bytes, tag))
    }

    /// Consume the request and verify a single complete response against its original selectors.
    /// # Errors
    /// Invalid framing, coordinates, authentication, freshness or capture limit.
    pub fn finish_reply(
        self,
        bytes: &[u8],
        maximum_bytes: usize,
    ) -> Result<LogHistoryObservation, LogHistoryCaptureError> {
        let invalid = LogHistoryCaptureError::InvalidMetadata;
        let record: &[u8; JOURNAL_REPLY_BYTES] = bytes.try_into().map_err(|_| invalid)?;
        if record[0] != 1 {
            return Err(invalid);
        }
        let mut payload = &record[2..];
        let anchor = u64::from_be_bytes(*take(&mut payload).ok_or(invalid)?);
        let anchor_position = match record[1] {
            0 if anchor == 0 => None,
            1 => Some(anchor),
            _ => return Err(invalid),
        };
        let source = &self
            .client
            .transport()
            .and_then(|s| s.channel_info())
            .ok_or(invalid)?
            .peer_identity
            .certificate_fingerprint;
        let snapshot = BorrowedLogHistorySnapshot {
            profile: self.profile,
            source,
            history: self.history,
            journal: self.journal,
            cursor: self.cursor,
            anchor_position,
            retained_from: u64::from_be_bytes(*take(&mut payload).ok_or(invalid)?),
            next_position: u64::from_be_bytes(*take(&mut payload).ok_or(invalid)?),
            observed_at_ms: u64::from_be_bytes(*take(&mut payload).ok_or(invalid)?),
        };
        self.finish(
            snapshot,
            payload.try_into().map_err(|_| invalid)?,
            maximum_bytes,
        )
    }
}

impl<S: ByteStream, C: MonotonicClock> TlsRequiredStream<S, RustlsSession, C> {
    fn route_binding<D: ByteStream, K: MonotonicClock>(
        &self,
        server: bool,
        carrier: &TlsRequiredStream<D, RustlsSession, K>,
    ) -> Option<[u8; 32]> {
        if self.channel_info()?.peer_identity.certificate_fingerprint
            != carrier
                .channel_info()?
                .peer_identity
                .certificate_fingerprint
        {
            return None;
        }
        carrier.channel_tag(
            server,
            b"EXPORTER-openiec61850-journal-carrier-v1",
            &[0; 32],
        )
    }

    fn route_tag(&self, server: bool, binding: &[u8; 32], bytes: &[u8]) -> Option<[u8; 32]> {
        let mut digest = Sha256::new();
        digest.update(binding);
        digest.update(bytes);
        self.channel_tag(
            server,
            b"EXPORTER-openiec61850-journal-request-v1",
            &digest.finalize().into(),
        )
    }

    /// Verify the request on its receiving carrier and selected MMS session before
    /// authorizing the decoded selectors or accessing the journal. Limit frame size
    /// before buffering. A retransmission on the same pair still needs authorization.
    pub fn verify_routed_request<'b, D: ByteStream, K: MonotonicClock>(
        &self,
        carrier: &TlsRequiredStream<D, RustlsSession, K>,
        bytes: &'b [u8],
        tag: &[u8; 32],
    ) -> Option<JournalEvidenceQuery<'b>> {
        let binding = self.route_binding(true, carrier)?;
        let expected = self.route_tag(true, &binding, bytes)?;
        if !bool::from(expected.ct_eq(tag)) {
            return None;
        }
        JournalEvidenceQuery::decode(bytes)
    }

    /// Encode a response for the authorized snapshot captured after receiving the query.
    /// Snapshot coordinates and observation time remain visible to the carrier.
    #[must_use]
    pub fn journal_history_reply(
        &self,
        query: &JournalEvidenceQuery<'_>,
        snapshot: BorrowedLogHistorySnapshot<'_>,
    ) -> Option<[u8; JOURNAL_REPLY_BYTES]> {
        if query.profile != snapshot.profile
            || query.history != snapshot.history
            || query.journal != snapshot.journal
            || query.cursor != snapshot.cursor
        {
            return None;
        }
        let tag = self.journal_history_tag(snapshot, query.challenge)?;
        let mut record = [0; JOURNAL_REPLY_BYTES];
        record[0] = 1;
        record[1] = u8::from(snapshot.anchor_position.is_some());
        for (out, value) in record[2..34].as_chunks_mut::<8>().0.iter_mut().zip([
            snapshot.anchor_position.unwrap_or(0),
            snapshot.retained_from,
            snapshot.next_position,
            snapshot.observed_at_ms,
        ]) {
            out.copy_from_slice(&value.to_be_bytes());
        }
        record[34..].copy_from_slice(&tag);
        Some(record)
    }
}
