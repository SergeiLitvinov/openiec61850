//! Coherent fixed-membership admission; declared charges are not physical storage proofs.
use super::{
    AdmissionError, AdmissionLimits, AdmissionSnapshot, CallerMmsEndpointConnection,
    CallerMmsPollEndpoint, MmsPhase,
};
pub(super) fn snapshot<R: CallerMmsPollEndpoint, S>(
    rows: &[CallerMmsEndpointConnection<R, S>],
) -> Result<AdmissionSnapshot, AdmissionError> {
    snapshot_iter(rows.iter())
}
pub(super) fn snapshot_iter<'a, R: CallerMmsPollEndpoint + 'a, S: 'a>(
    rows: impl Iterator<Item = &'a CallerMmsEndpointConnection<R, S>>,
) -> Result<AdmissionSnapshot, AdmissionError> {
    let mut usage = AdmissionSnapshot {
        connections: 0,
        handshakes: 0,
        buffered_octets: 0,
    };
    for row in rows {
        usage.connections += 1;
        let bytes = row
            .buffered_octets
            .filter(|bytes| *bytes != 0)
            .ok_or(AdmissionError::InvalidLimits)?;
        usage.buffered_octets = usage
            .buffered_octets
            .checked_add(bytes)
            .ok_or(AdmissionError::BufferedOctetLimit)?;
        if matches!(
            row.endpoint.mms_phase(),
            MmsPhase::Starting | MmsPhase::Requested
        ) {
            usage.handshakes += 1;
        }
    }
    Ok(usage)
}
pub(super) fn check_limits<R: CallerMmsPollEndpoint, S>(
    rows: &[CallerMmsEndpointConnection<R, S>],
    limits: AdmissionLimits,
) -> Result<(), AdmissionError> {
    if !limits.is_valid() {
        return Err(AdmissionError::InvalidLimits);
    }
    if rows.len() > limits.max_connections {
        return Err(AdmissionError::ConnectionLimit);
    }
    let usage = snapshot(rows)?;
    limits.check_usage(usage)
}
