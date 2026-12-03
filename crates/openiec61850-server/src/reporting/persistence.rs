//! Durable, versioned checkpoint for buffered report state.

#[cfg(test)]
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use openiec61850_mms::data::{DataError, DataLimits, decode_data_with_limits};

use super::{InclusionReason, PendingEvent, ReportClass, ReportEngine};

const MAGIC: &[u8; 4] = b"ORB1";
const NONE_VALUE: u32 = u32::MAX;

/// Buffered-report checkpoint failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CheckpointError {
    /// Checkpoints apply only to buffered report control blocks.
    NotBuffered,
    /// Reporting must be disabled before checkpoint or restore.
    Enabled,
    /// A segmented logical report is currently being emitted.
    SegmentActive,
    /// Checkpoint exceeds its configured bound or a representable field size.
    SizeLimit(usize),
    /// Checkpoint framing or a field value is invalid.
    Malformed(&'static str),
    /// Checkpoint belongs to a different report configuration or data set.
    ConfigurationMismatch,
    /// A stored MMS Data value is invalid.
    Data(DataError),
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotBuffered => formatter.write_str("checkpoint requires buffered reporting"),
            Self::Enabled => formatter.write_str("checkpoint requires disabled reporting"),
            Self::SegmentActive => formatter.write_str("report segment emission is active"),
            Self::SizeLimit(limit) => write!(formatter, "report checkpoint exceeds limit {limit}"),
            Self::Malformed(field) => write!(formatter, "malformed report checkpoint {field}"),
            Self::ConfigurationMismatch => {
                formatter.write_str("report checkpoint configuration mismatch")
            }
            Self::Data(error) => error.fmt(formatter),
        }
    }
}

impl Error for CheckpointError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Data(error) => Some(error),
            _ => None,
        }
    }
}

impl From<DataError> for CheckpointError {
    fn from(error: DataError) -> Self {
        Self::Data(error)
    }
}

fn next_event_ordinal(count: usize) -> Result<u64, CheckpointError> {
    u64::try_from(count)
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or(CheckpointError::Malformed("event ordinal"))
}

fn push_u16(value: u16, output: &mut Vec<u8>) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn push_u32(value: usize, limit: usize, output: &mut Vec<u8>) -> Result<(), CheckpointError> {
    let value = u32::try_from(value).map_err(|_| CheckpointError::SizeLimit(limit))?;
    output.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn push_u64(value: u64, output: &mut Vec<u8>) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn push_bytes(value: &[u8], limit: usize, output: &mut Vec<u8>) -> Result<(), CheckpointError> {
    push_u32(value.len(), limit, output)?;
    output.extend_from_slice(value);
    Ok(())
}

fn reason_byte(reason: InclusionReason) -> u8 {
    match reason {
        InclusionReason::DataChange => 0,
        InclusionReason::QualityChange => 1,
        InclusionReason::DataUpdate => 2,
        InclusionReason::Integrity => 3,
        InclusionReason::GeneralInterrogation => 4,
        InclusionReason::DataAndQualityChange => 5,
        InclusionReason::DataChangeAndUpdate => 6,
        InclusionReason::QualityChangeAndUpdate => 7,
        InclusionReason::DataQualityChangeAndUpdate => 8,
    }
}

fn byte_reason(value: u8) -> Result<InclusionReason, CheckpointError> {
    match value {
        0 => Ok(InclusionReason::DataChange),
        1 => Ok(InclusionReason::QualityChange),
        2 => Ok(InclusionReason::DataUpdate),
        3 => Ok(InclusionReason::Integrity),
        4 => Ok(InclusionReason::GeneralInterrogation),
        5 => Ok(InclusionReason::DataAndQualityChange),
        6 => Ok(InclusionReason::DataChangeAndUpdate),
        7 => Ok(InclusionReason::QualityChangeAndUpdate),
        8 => Ok(InclusionReason::DataQualityChangeAndUpdate),
        _ => Err(CheckpointError::Malformed("inclusion reason")),
    }
}

struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8], CheckpointError> {
        let end = self
            .offset
            .checked_add(size)
            .ok_or(CheckpointError::Malformed("length"))?;
        let value = self
            .input
            .get(self.offset..end)
            .ok_or(CheckpointError::Malformed("truncated field"))?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, CheckpointError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CheckpointError> {
        let bytes: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| CheckpointError::Malformed("u16"))?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, CheckpointError> {
        let bytes: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| CheckpointError::Malformed("u32"))?;
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, CheckpointError> {
        let bytes: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| CheckpointError::Malformed("u64"))?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn bytes(&mut self, limit: usize) -> Result<&'a [u8], CheckpointError> {
        let size =
            usize::try_from(self.u32()?).map_err(|_| CheckpointError::Malformed("byte length"))?;
        if size > limit {
            return Err(CheckpointError::SizeLimit(limit));
        }
        self.take(size)
    }

    fn finish(self) -> Result<(), CheckpointError> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(CheckpointError::Malformed("trailing data"))
        }
    }
}

impl ReportEngine {
    /// Encodes disabled buffered state into the versioned `ORB1` checkpoint format atomically.
    ///
    /// Ownership and monotonic deadlines are deliberately not persisted.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointError`] for an incompatible state or exceeded size limits.
    pub fn encode_checkpoint(&self, output: &mut Vec<u8>) -> Result<(), CheckpointError> {
        self.checkpoint_state()?;
        let limit = self.limits.max_checkpoint_size;
        let mut encoded = Vec::new();
        encoded.extend_from_slice(MAGIC);
        push_bytes(self.config.report_id.as_bytes(), limit, &mut encoded)?;
        push_bytes(self.config.data_set.as_bytes(), limit, &mut encoded)?;
        encoded.extend_from_slice(&self.config.configuration_revision.to_be_bytes());
        push_u32(self.members.len(), limit, &mut encoded)?;
        for member in &self.members {
            push_bytes(member.as_bytes(), limit, &mut encoded)?;
        }
        push_u16(self.sequence_number, &mut encoded);
        push_u64(self.next_entry_id, &mut encoded);
        encoded.push(u8::from(self.overflow));
        push_u32(self.current_values.len(), limit, &mut encoded)?;
        for value in &self.current_values {
            match value {
                Some(value) => push_bytes(value, limit, &mut encoded)?,
                None => encoded.extend_from_slice(&NONE_VALUE.to_be_bytes()),
            }
        }
        push_u32(self.pending.len(), limit, &mut encoded)?;
        for event in &self.pending {
            push_u32(event.member_index, limit, &mut encoded)?;
            encoded.push(reason_byte(event.reason));
            push_u64(event.recorded_at, &mut encoded);
            push_bytes(&event.encoded_value, limit, &mut encoded)?;
        }
        if encoded.len() > limit {
            return Err(CheckpointError::SizeLimit(limit));
        }
        output.extend_from_slice(&encoded);
        Ok(())
    }

    /// Atomically restores a disabled buffered engine from an `ORB1` checkpoint.
    ///
    /// Queued events become immediately due at caller-supplied monotonic time `now`. Ownership and
    /// an enabled state must be established separately by the Report Control Block layer.
    ///
    /// # Errors
    ///
    /// Returns [`CheckpointError`] for invalid input, mismatched configuration, invalid MMS Data,
    /// incompatible state, or exceeded resource limits. State remains unchanged on error.
    pub fn restore_checkpoint(&mut self, input: &[u8], now: u64) -> Result<(), CheckpointError> {
        self.checkpoint_state()?;
        if input.len() > self.limits.max_checkpoint_size {
            return Err(CheckpointError::SizeLimit(self.limits.max_checkpoint_size));
        }
        let mut cursor = Cursor::new(input);
        if cursor.take(MAGIC.len())? != MAGIC {
            return Err(CheckpointError::Malformed("magic"));
        }
        if cursor.bytes(self.limits.max_reference_length)? != self.config.report_id.as_bytes()
            || cursor.bytes(self.limits.max_reference_length)? != self.config.data_set.as_bytes()
            || cursor.u32()? != self.config.configuration_revision
        {
            return Err(CheckpointError::ConfigurationMismatch);
        }
        let member_count = usize::try_from(cursor.u32()?)
            .map_err(|_| CheckpointError::Malformed("member count"))?;
        if member_count != self.members.len() {
            return Err(CheckpointError::ConfigurationMismatch);
        }
        for member in &self.members {
            if cursor.bytes(self.limits.max_reference_length)? != member.as_bytes() {
                return Err(CheckpointError::ConfigurationMismatch);
            }
        }
        let sequence_number = cursor.u16()?;
        let next_entry_id = cursor.u64()?;
        let overflow = match cursor.u8()? {
            0 => false,
            1 => true,
            _ => return Err(CheckpointError::Malformed("overflow flag")),
        };
        let current_count = usize::try_from(cursor.u32()?)
            .map_err(|_| CheckpointError::Malformed("current value count"))?;
        if current_count != self.members.len() {
            return Err(CheckpointError::ConfigurationMismatch);
        }
        let data_limits = DataLimits {
            max_encoded_size: self.limits.max_value_size,
            max_value_octets: self.limits.max_value_size,
            ..DataLimits::default()
        };
        let mut current_values = Vec::with_capacity(current_count);
        for _ in 0..current_count {
            let size = cursor.u32()?;
            if size == NONE_VALUE {
                current_values.push(None);
            } else {
                let size = usize::try_from(size)
                    .map_err(|_| CheckpointError::Malformed("current value size"))?;
                if size > self.limits.max_value_size {
                    return Err(CheckpointError::SizeLimit(self.limits.max_value_size));
                }
                let value = cursor.take(size)?;
                decode_data_with_limits(value, data_limits)?;
                current_values.push(Some(value.to_vec()));
            }
        }
        let pending_count = usize::try_from(cursor.u32()?)
            .map_err(|_| CheckpointError::Malformed("pending count"))?;
        if pending_count > self.limits.max_pending_events {
            return Err(CheckpointError::SizeLimit(self.limits.max_pending_events));
        }
        let mut pending = alloc::collections::VecDeque::with_capacity(pending_count);
        let mut pending_bytes = 0_usize;
        for _ in 0..pending_count {
            let member_index = usize::try_from(cursor.u32()?)
                .map_err(|_| CheckpointError::Malformed("member index"))?;
            if member_index >= self.members.len() {
                return Err(CheckpointError::Malformed("member index"));
            }
            let reason = byte_reason(cursor.u8()?)?;
            let recorded_at = cursor.u64()?;
            let value = cursor.bytes(self.limits.max_value_size)?;
            decode_data_with_limits(value, data_limits)?;
            pending_bytes = pending_bytes
                .checked_add(value.len())
                .ok_or(CheckpointError::SizeLimit(self.limits.max_pending_bytes))?;
            if pending_bytes > self.limits.max_pending_bytes {
                return Err(CheckpointError::SizeLimit(self.limits.max_pending_bytes));
            }
            pending.push_back(PendingEvent {
                ordinal: next_event_ordinal(pending.len())?,
                member_index,
                encoded_value: super::Shared::from(value),
                reason,
                recorded_at,
            });
        }
        cursor.finish()?;

        let next_event_ordinal = next_event_ordinal(pending.len())?;
        self.current_values = current_values;
        self.pending = pending;
        self.next_event_ordinal = next_event_ordinal;
        self.pending_bytes = pending_bytes;
        self.next_emit = (!self.pending.is_empty()).then_some(now);
        self.next_integrity = None;
        self.sequence_number = sequence_number;
        self.next_entry_id = next_entry_id;
        self.overflow = overflow;
        Ok(())
    }

    fn checkpoint_state(&self) -> Result<(), CheckpointError> {
        if self.config.class != ReportClass::Buffered {
            Err(CheckpointError::NotBuffered)
        } else if self.enabled {
            Err(CheckpointError::Enabled)
        } else if self.active_report.is_some() || self.prepared.is_some() {
            Err(CheckpointError::SegmentActive)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use openiec61850_mms::data::Data;

    use super::*;
    use crate::reporting::{ReportConfig, ReportLimits, TriggerOptions};

    fn engine() -> ReportEngine {
        ReportEngine::new(
            ReportConfig {
                report_id: "LD0/LLN0.BR.B1".into(),
                data_set: "LD0/LLN0$DS".into(),
                class: ReportClass::Buffered,
                configuration_revision: 4,
                buffer_time: 10,
                integrity_period: None,
                triggers: TriggerOptions::all(),
            },
            vec!["LD0/LLN0.Mod.stVal".into()],
            ReportLimits::default(),
        )
        .expect("engine")
    }

    #[test]
    fn round_trips_buffered_state_and_emits_immediately() {
        let mut source = engine();
        source
            .record_data(0, &Data::Integer(7), InclusionReason::DataChange, 11)
            .expect("record");
        let mut checkpoint = vec![0xaa];
        source
            .encode_checkpoint(&mut checkpoint)
            .expect("checkpoint");

        let mut restored = engine();
        restored
            .restore_checkpoint(&checkpoint[1..], 100)
            .expect("restore");
        restored.enable(100).expect("enable");
        let report = restored.poll(100).expect("poll").expect("report");
        assert_eq!(report.entries[0].recorded_at, 11);
        assert_eq!(report.entry_id, Some(1));
    }

    #[test]
    fn combined_reasons_survive_checkpoint_without_changing_legacy_codes() {
        assert_eq!(reason_byte(InclusionReason::DataChange), 0);
        assert_eq!(reason_byte(InclusionReason::GeneralInterrogation), 4);
        for reason in [
            InclusionReason::DataAndQualityChange,
            InclusionReason::DataChangeAndUpdate,
            InclusionReason::QualityChangeAndUpdate,
            InclusionReason::DataQualityChangeAndUpdate,
        ] {
            let mut source = engine();
            source
                .record_data(0, &Data::Integer(7), reason, 11)
                .unwrap();
            let mut checkpoint = Vec::new();
            source.encode_checkpoint(&mut checkpoint).unwrap();
            let mut restored = engine();
            restored.restore_checkpoint(&checkpoint, 100).unwrap();
            restored.enable(100).unwrap();
            assert_eq!(
                restored.poll(100).unwrap().unwrap().entries[0].reason,
                reason
            );
        }
    }

    #[test]
    fn malformed_restore_is_atomic() {
        let mut engine = engine();
        engine
            .record_data(0, &Data::Integer(1), InclusionReason::DataChange, 0)
            .expect("record");
        let mut before = Vec::new();
        engine.encode_checkpoint(&mut before).expect("before");
        assert!(engine.restore_checkpoint(b"ORB1", 0).is_err());
        let mut after = Vec::new();
        engine.encode_checkpoint(&mut after).expect("after");
        assert_eq!(after, before);
    }
}
