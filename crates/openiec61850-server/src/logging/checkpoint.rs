//! Versioned local persistence format, separate from MMS ReadJournal.
use super::{LogLimits, LogStore};
use std::io::{self, Read, Write};

const MAGIC: &[u8; 8] = b"OIECLOG\x01";

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid journal checkpoint")
}

fn read_bytes<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

impl LogStore {
    /// Write one complete retained window with its original IDs, overflow flag
    /// and next ID. The application publishes the file atomically and durably.
    /// # Errors
    /// Propagates output errors. Discard incomplete output.
    pub fn write_checkpoint(&self, mut output: impl Write) -> io::Result<()> {
        let (first, next) = self.retained_interval();
        output.write_all(MAGIC)?;
        output.write_all(&[u8::from(self.overflowed)])?;
        output.write_all(&first.to_be_bytes())?;
        output.write_all(&next.to_be_bytes())?;
        for entry in &self.entries {
            output.write_all(&entry.timestamp.to_be_bytes())?;
            output.write_all(&entry.reason.to_be_bytes())?;
            output.write_all(&(entry.encoded_data.len() as u64).to_be_bytes())?;
            output.write_all(&entry.encoded_data)?;
        }
        Ok(())
    }

    /// Reconstruct one entire finite checkpoint under caller-provided limits.
    /// IDs are consecutive from the saved retention boundary. No record can be
    /// silently evicted during import. Authenticate the restored window before
    /// using it to resume a prior history epoch.
    /// # Errors
    /// Input failure, invalid framing, unsupported version, data, time or limits.
    pub fn read_checkpoint(mut input: impl Read, limits: LogLimits) -> io::Result<Self> {
        let mut store = Self::new(limits).map_err(|_| invalid())?;
        if &read_bytes::<8>(&mut input)? != MAGIC {
            return Err(invalid());
        }
        let overflowed = match read_bytes(&mut input)? {
            [0] => false,
            [1] => true,
            _ => return Err(invalid()),
        };
        let first = u64::from_be_bytes(read_bytes(&mut input)?);
        let next = u64::from_be_bytes(read_bytes(&mut input)?);
        let count = next.checked_sub(first).ok_or_else(invalid)?;
        if first == 0
            || count > limits.max_entries as u64
            || (count == 0 && first != 1)
            || (overflowed && first == 1)
        {
            return Err(invalid());
        }
        store.next_entry_id = first;
        let mut data = Vec::new();
        for _ in 0..count {
            let timestamp = u64::from_be_bytes(read_bytes(&mut input)?);
            let reason = u16::from_be_bytes(read_bytes(&mut input)?);
            let size = usize::try_from(u64::from_be_bytes(read_bytes(&mut input)?))
                .map_err(|_| invalid())?;
            if size > limits.max_entry_octets || size > limits.max_total_octets - store.total_octets
            {
                return Err(invalid());
            }
            data.clear();
            input.by_ref().take(size as u64).read_to_end(&mut data)?;
            if data.len() != size {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            store
                .append(timestamp, reason, &data)
                .map_err(|_| invalid())?;
        }
        #[allow(clippy::unbuffered_bytes, reason = "Single trailing byte probe at EOF")]
        if input.bytes().next().transpose()?.is_some() {
            return Err(invalid());
        }
        store.overflowed = overflowed;
        Ok(store)
    }
}
